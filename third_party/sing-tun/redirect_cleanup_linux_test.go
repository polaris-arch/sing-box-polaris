//go:build linux && !android

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func TestNFQueueFirstPacketWaitsForPublicationOrRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		h := &nfqueueHandler{ctx: ctx, cancel: cancel, ready: new(atomic.Pointer[chan struct{}])}
		for _, publish := range []bool{true, true, false} {
			ready := make(chan struct{})
			h.ready.Store(&ready)
			done := make(chan int, 1)
			go func() { done <- h.handlePacket(nfqueue.Attribute{}) }()
			synctest.Wait()
			if len(done) != 0 {
				t.Fatal("reader advanced before publication")
			}
			if publish {
				close(*h.ready.Swap(nil))
				if <-done != 0 {
					t.Fatal("reader did not resume after publication")
				}
				continue
			}
			h.Close()
			if <-done != 1 {
				t.Fatal("reader did not exit on rollback")
			}
		}
	})
	t.Run("handover after readiness check", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := &nfqueueHandler{ctx: ctx, cancel: cancel, ready: new(atomic.Pointer[chan struct{}])}
			h.handler = nfqueueWaitTestHandler{judge: func(ctx context.Context) FlowVerdict {
				ready := make(chan struct{})
				h.ready.Store(&ready)
				select {
				case <-ready:
				case <-ctx.Done():
				}
				return FlowVerdict{Action: ActionDrop}
			}}
			id := uint32(1)
			payload, _ := ownershipPacket(unix.IPPROTO_UDP)
			done := make(chan int, 1)
			go func() { done <- h.handlePacket(nfqueue.Attribute{PacketID: &id, Payload: &payload}) }()
			synctest.Wait()
			if h.ready.Load() == nil || len(done) != 0 {
				t.Fatal("reader did not wait after the handover began during packet handling")
			}
			h.Close()
			if <-done != 1 {
				t.Fatal("closing the reader did not cancel the late wait")
			}
		})
	})
}

type nfqueueWaitTestHandler struct {
	AutoRedirectHandler
	judge func(context.Context) FlowVerdict
}

func (h nfqueueWaitTestHandler) JudgeFlowContext(ctx context.Context, _ uint8, _, _ netip.AddrPort, _ []byte) FlowVerdict {
	return h.judge(ctx)
}

// The executable fake is the only available iptables implementation. It keeps
// A's live rules in a file and changes them if B issues any cleanup mutation.
// No listener, NFQueue, route, namespace, or real firewall operation is needed.
func redirectCleanupFixture(t *testing.T) (*autoRedirect, string, string, string) {
	t.Helper()
	directory := t.TempDir()
	state := filepath.Join(directory, "active-a")
	trace := filepath.Join(directory, "commands")
	active := "-N cleanup-test-output\n-A OUTPUT -j cleanup-test-output\n"
	if err := os.WriteFile(state, []byte(active), 0600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> "$REDIRECT_CLEANUP_TRACE"
case " $* " in
  *" -S "*)
    while IFS= read -r line; do printf '%s\n' "$line"; done < "$REDIRECT_CLEANUP_STATE"
    ;;
  *" -D "*|*" -F "*|*" -X "*)
    printf '%s\n' 'changed by cleanup' > "$REDIRECT_CLEANUP_STATE"
    ;;
esac
`
	for _, name := range []string{"iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", directory)
	t.Setenv("REDIRECT_CLEANUP_STATE", state)
	t.Setenv("REDIRECT_CLEANUP_TRACE", trace)
	redirect, err := NewAutoRedirect(AutoRedirectOptions{
		TunOptions: &Options{
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/30")},
		},
		Context:            context.Background(),
		TableName:          "cleanup-test",
		DisableNFTables:    true,
		CustomRedirectPort: func() int { return 12345 },
	})
	if err != nil {
		t.Fatal(err)
	}
	return redirect.(*autoRedirect), state, trace, active
}

func redirectCleanupRead(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestAutoRedirectCloseBeforeFirewallSetupPreservesRunningInstance(t *testing.T) {
	for _, stage := range []string{"unstarted", "initialize-error", "nfqueue-error", "foreign-chains"} {
		t.Run(stage, func(t *testing.T) {
			r, state, trace, active := redirectCleanupFixture(t)
			switch stage {
			case "initialize-error":
				r.tunOptions.ExcludeMPTCP = true
				if err := r.Start(); err == nil {
					t.Fatal("expected initialization rejection before any acquisition")
				}
			case "nfqueue-error":
				failure := errors.New("injected NFQueue start failure")
				called := false
				err := r.startWithNFQueue(func(routeAddresses) error { called = true; return failure })
				if !called || !errors.Is(err, failure) {
					t.Fatalf("NFQueue failure was not reached: called=%v err=%v", called, err)
				}
				if r.redirectServer != nil {
					t.Fatal("custom redirect port unexpectedly acquired a listener")
				}
			case "foreign-chains":
				// The bound queue proves nothing about chains that never queue to it.
				if err := r.startWithNFQueue(func(routeAddresses) error { return nil }); err == nil || !strings.Contains(err.Error(), "do not queue only to NFQUEUE") {
					t.Fatalf("chains without this instance's NFQUEUE were not refused: %v", err)
				}
			}
			for range 2 {
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if got := redirectCleanupRead(t, state); got != active {
				t.Fatalf("B changed A's active rules: %q", got)
			}
			commands := redirectCleanupRead(t, trace)
			for _, line := range strings.Split(strings.TrimSpace(commands), "\n") {
				if line != "" && !strings.HasSuffix(line, " -S") {
					t.Fatalf("unexpected command before firewall setup: %q", line)
				}
			}
			if (stage == "unstarted" || stage == "initialize-error" || stage == "nfqueue-error") && commands != "-w -t nat -S\n" {
				t.Fatalf("expected only the original read-only capability probe: %q", commands)
			}
		})
	}
}

func TestAutoRedirectAttemptWithoutReceiptPreservesExistingFirewall(t *testing.T) {
	r, _, trace, _ := redirectCleanupFixture(t)
	// An attempt alone is not a receipt for any successfully installed rule.
	r.firewallSetupAttempted.Store(true)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	first := redirectCleanupRead(t, trace)
	if first != "-w -t nat -S\n" {
		t.Fatalf("attempt without receipts mutated external firewall: %q", first)
	}

}

func TestAutoRedirectNFTCloseWithoutSetupDoesNotEnterCleanup(t *testing.T) {
	// Nil options are a tripwire: entering the NFT cleanup branch would fail
	// before any namespace or firewall call. An unstarted close needs neither.
	r := &autoRedirect{useNFTables: true}
	for range 2 {
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRedirectServerCloseKeepsOnlyLocalConnections(t *testing.T) {
	var forwarded netip.Addr
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		if prefix, ok := address.(*net.IPNet); ok {
			if addr, _ := netip.AddrFromSlice(prefix.IP); addr.Unmap().Is4() && !addr.IsLoopback() {
				forwarded = addr.Unmap()
				break
			}
		}
	}
	if !forwarded.IsValid() {
		t.Skip("no non-loopback IPv4 address to stand in for a forwarded flow")
	}
	listener, err := net.ListenTCP("tcp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	server := &RedirectServer{listener: listener, connections: make(map[*net.TCPConn]struct{})}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	accept := func(address netip.Addr) (net.Conn, *net.TCPConn) {
		client, err := net.Dial("tcp4", netip.AddrPortFrom(address, port).String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		conn, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		server.connections[conn] = struct{}{}
		return client, conn
	}
	forwardedClient, _ := accept(forwarded)
	released := 0
	if server.keepLocalConnections(func() { released++ }) {
		t.Fatal("a forwarded flow counted as local")
	}
	var local [2]*net.TCPConn
	clients := make(map[net.Conn]bool)
	clients[forwardedClient] = false
	for i := range local {
		var client net.Conn
		client, local[i] = accept(netip.MustParseAddr("127.0.0.1"))
		clients[client] = true
	}
	if !server.keepLocalConnections(func() { released++ }) {
		t.Fatal("local flows not reported")
	}
	reset := false
	(&autoRedirect{redirectServer: server}).OnRedirectReset(func() { reset = true })
	if err := server.Close(); err != nil || !reset {
		t.Fatal("missing forwarded reset on close:", err)
	}
	for client, wantKept := range clients {
		_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := client.Read(make([]byte, 1))
		var netErr net.Error
		kept := errors.As(err, &netErr) && netErr.Timeout()
		if kept != wantKept {
			t.Fatalf("%s: kept=%v err=%v", client.LocalAddr(), kept, err)
		}
	}
	// Only the end of the last kept flow releases its NAT.
	for i, conn := range local {
		if released != 0 {
			t.Fatal("released before the last kept flow ended")
		}
		_ = conn.Close()
		server.connectionClosed(conn)
		if i == len(local)-1 && released != 1 {
			t.Fatal("last kept flow did not release", released)
		}
	}
}

// Kept local flows from sockets bound to an interface, such as a dialer with
// auto-detect-interface, reach the closed server only through the redirect
// routes: Close leaves them to the release of the hold.
func TestAutoRedirectCloseKeepsRedirectRoutesOfKeptFlows(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r := &autoRedirect{
		redirectServer:          &RedirectServer{listener: listener, connections: map[*net.TCPConn]struct{}{conn: {}}},
		redirectRouteTableIndex: 0x7ffffff0,
	}
	r.redirectOwnedRules.rules = []*netlink.Rule{{Priority: redirectRouteRulePriority, Table: r.redirectRouteTableIndex, Family: unix.AF_INET}}
	r.KeepLocalConnections(func() {})
	t.Cleanup(func() { r.KeepLocalConnections(nil) })
	r.OnRedirectReset(func() { t.Fatal("retained local flow reported as reset") })
	if err := r.redirectServer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.cleanupRedirectRoutes(); err != nil || len(r.redirectOwnedRules.rules) != 1 {
		t.Fatalf("close removed the redirect routes of kept flows: err=%v rules=%d", err, len(r.redirectOwnedRules.rules))
	}
}

func TestRedirectServerCloseWithoutKeptFlowsReleasesAtOnce(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	released := false
	server := &RedirectServer{listener: listener, connections: make(map[*net.TCPConn]struct{}), keepLocal: func() { released = true }}
	server.onReset = func() { t.Fatal("an empty listener reset no sessions") }
	if err := server.Close(); err != nil || !released {
		t.Fatal("flows that all ended before Close left the release pending:", err)
	}
}

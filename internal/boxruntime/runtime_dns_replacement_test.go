package boxruntime

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mdns "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Box.New, the production TCP transport and its bound detour execute the wire
// query. Only the remote DNS peer is an in-memory fixture. The answer identifies
// the destination actually dialed, rather than the candidate's declared digest.
func TestRuntimeDNSOptionsReplaceActualTargetAndRetainOldLease(t *testing.T) {
	// A physical detour is captured exactly. A group detour is late-bound by the
	// reused router: it follows the admitted view, never the constructor graph.
	for _, detour := range []string{"a", "select"} {
		t.Run(detour, func(t *testing.T) { runtimeTestDNSOptionsReplace(t, detour) })
	}
}

type runtimeDNSDeadline struct {
	adapter.DNSTransport
	deadline time.Time
}

func (d *runtimeDNSDeadline) Exchange(ctx context.Context, query *mdns.Msg) (*mdns.Msg, error) {
	d.deadline, _ = ctx.Deadline()
	return dns.FixedResponse(query.Id, query.Question[0], []netip.Addr{netip.MustParseAddr("192.0.2.60")}, 60), nil
}

func TestRuntimeDNSTimeoutKeepsReverseMapping(t *testing.T) {
	config := func(timeout string) []byte {
		return []byte(strings.Replace(string(runtimeTestConfig(1080, "resolver.test")), `"dns":{`, `"dns":{"reverse_mapping":true,`+timeout, 1))
	}
	f, options := newRuntimeTestConstruction(t, config(`"timeout":"3s",`), nil)
	runtimeResourceNew(t, f, options)
	f.start(t)
	before, old := f.acquire(t)
	query := func(lease adapter.RuntimeLease, override, want time.Duration) {
		t.Helper()
		wire := &runtimeDNSDeadline{DNSTransport: lease.View().DNSTransportManager().Default()}
		ctx := adapter.ContextWithRuntimeLease(t.Context(), lease)
		start := time.Now()
		_, err := lease.View().DNSRouter().Exchange(ctx, new(mdns.Msg).SetQuestion("before.test.", mdns.TypeA), adapter.DNSQueryOptions{
			Transport: wire, Timeout: override, DisableCache: true,
		})
		require.NoError(t, err)
		require.WithinRange(t, wire.deadline, start.Add(want), time.Now().Add(want))
	}
	check := func(view *runtimeView) {
		t.Helper()
		domain, ok := view.DNSRouter().LookupReverseMapping(netip.MustParseAddr("192.0.2.60"))
		require.True(t, ok)
		require.Equal(t, "before.test", domain)
	}
	query(before, 0, 3*time.Second)
	check(old)
	lookup := func(ctx context.Context, router adapter.DNSRouter, override, want time.Duration) {
		t.Helper()
		wire := &runtimeDNSDeadline{DNSTransport: old.DNSTransportManager().Default()}
		start := time.Now()
		_, err := router.Lookup(ctx, "candidate.test", adapter.DNSQueryOptions{
			Transport: wire, Timeout: override, Strategy: C.DomainStrategyIPv4Only, DisableCache: true,
		})
		require.NoError(t, err)
		require.WithinRange(t, wire.deadline, start.Add(want), time.Now().Add(want))
	}
	domainConfig := func(timeout string) []byte {
		return []byte(strings.Replace(string(config(timeout)), `"server":"192.0.2.1"`, `"server":"gateway.test"`, 1))
	}
	var componentCtx context.Context
	f.setConstructorHook(func(member *runtimeTestSocks) error {
		if member.Tag() != "a" {
			return nil
		}
		componentCtx = member.ctx
		dialDNS := service.FromContext[adapter.DNSRouter](componentCtx)
		directDNS := service.FromContext[adapter.DNSRuleSetUpdateValidator](componentCtx).(*dns.Router)
		require.Same(t, old.DNSRouter(), directDNS)
		lookup(componentCtx, directDNS, 0, 4*time.Second)
		lookup(t.Context(), dialDNS, 0, 4*time.Second)
		lookup(t.Context(), dialDNS, 2*time.Second, 2*time.Second)
		lookup(adapter.ContextWithRuntimeLease(componentCtx, before), directDNS, 0, 3*time.Second)
		lookup(t.Context(), directDNS, 0, 3*time.Second)
		return nil
	})
	_, change := f.plan(t, domainConfig(`"timeout":"4s",`))
	applied, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", change)
	require.NoError(t, err)
	require.Equal(t, old.Identity().Revision+1, applied.Active.Revision)
	require.NotNil(t, componentCtx)
	f.setConstructorHook(nil)
	after, current := f.acquire(t)
	check(current) // No fresh answer yet.
	query(after, 0, 4*time.Second)
	query(before, 0, 3*time.Second)
	query(after, 2*time.Second, 2*time.Second)
	_, reset := f.plan(t, domainConfig(""))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), reset))
	restored, _ := f.acquire(t)
	query(restored, 0, C.DNSTimeout)
	lookup(componentCtx, old.DNSRouter(), 0, C.DNSTimeout)
}

// Keep the cache file and DNS transport identical across isolated instances.
// The selected proxy is a transitive dependency of the DNS client.
func TestRuntimeDNSCacheBindsCapturedDetourAcrossInstances(t *testing.T) {
	t.Run("captured", func(t *testing.T) { runtimeTestDNSCacheDetour(t, "a", false) })
	t.Run("late-bound", func(t *testing.T) { runtimeTestDNSCacheDetour(t, "select", true) })
}

func runtimeTestDNSCacheDetour(t *testing.T, detour string, lateBound bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cache.db")
	rootPath := filepath.Join(t.TempDir(), "roots.pem")
	r3SourceWrite(t, rootPath, r3SourceRootPEM(t, 1))
	for _, test := range []struct {
		name         string
		port         int
		unusedPort   uint16
		rotateRoots  bool
		hotApply     bool
		answer, want string
	}{
		{"initial", 1080, 2080, false, false, "192.0.2.10", "192.0.2.10"},
		{"same detour and roots reuse answer", 1080, 2080, false, false, "192.0.2.11", "192.0.2.10"},
		{"unreferenced outbound change reuses answer", 1080, 2081, false, false, "192.0.2.15", "192.0.2.10"},
		{"changed detour refreshes answer", 1081, 2081, false, false, "192.0.2.12", "192.0.2.12"},
		{"changed roots refresh answer", 1081, 2081, true, false, "192.0.2.13", "192.0.2.13"},
		{"same rotated roots reuse answer", 1081, 2081, false, true, "192.0.2.14", "192.0.2.13"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.rotateRoots {
				r3SourceWrite(t, rootPath, r3SourceRootPEM(t, 2))
			}
			server := newRuntimeDNSWireServer(t, nil)
			config := r3SourceRootConfig(t, runtimeTestConfig(test.port, "resolver.test"), rootPath)
			f, options := newRuntimeTestConstruction(t, config, func(o *runtimeTestSocks) error {
				o.dialHook = func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
					if o.Tag() != "a" {
						return nil, fmt.Errorf("unexpected DNS detour: %s", o.Tag())
					}
					return server.dial(ctx, test.answer)
				}
				return nil
			})
			options.Experimental = &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{Enabled: true, Path: path, StoreDNS: true}}
			var serverOptions option.RemoteDNSServerOptions
			serverOptions.Server = "192.0.2.53"
			serverOptions.Detour = detour
			options.DNS.Servers[0].Type = C.DNSTypeTCP
			options.DNS.Servers[0].Options = &serverOptions
			options.Outbounds = append(options.Outbounds, option.Outbound{Type: C.TypeSOCKS, Tag: "unused", Options: &option.SOCKSOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "192.0.2.3", ServerPort: test.unusedPort}, Version: "5",
			}})
			if lateBound {
				other := serverOptions
				other.Server = "192.0.2.54"
				options.DNS.Servers = append(options.DNS.Servers, option.DNSServerOptions{Type: C.DNSTypeTCP, Tag: "other", Options: &other})
			}
			runtimeResourceNew(t, f, options)
			f.start(t)
			checkAnswer := func(lease adapter.RuntimeLease, want string) {
				t.Helper()
				ctx := adapter.ContextWithRuntimeLease(runtimeTestContext(t), lease)
				response, err := lease.View().DNSRouter().Exchange(ctx, new(mdns.Msg).SetQuestion("cached.test.", mdns.TypeA), adapter.DNSQueryOptions{})
				require.NoError(t, err)
				require.Len(t, response.Answer, 1)
				require.Equal(t, want, response.Answer[0].(*mdns.A).A.String())
			}
			lease, view := f.acquire(t)
			checkAnswer(lease, test.want)
			if lateBound && test.hotApply {
				options.Outbounds[len(options.Outbounds)-1].Options.(*option.SOCKSOutboundOptions).ServerPort++
				_, unrelated := f.plan(t, runtimeResourceEncode(t, f, options.Options))
				runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), unrelated))
				unchanged, unchangedView := f.acquire(t)
				require.Equal(t, view.componentIDs["dns-router"], unchangedView.componentIDs["dns-router"])
				checkAnswer(unchanged, test.want)
				options.Outbounds[0].Options.(*option.SOCKSOutboundOptions).ServerPort++
				_, apply := f.plan(t, runtimeResourceEncode(t, f, options.Options))
				runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), apply))
				current, _ := f.acquire(t)
				checkAnswer(current, test.answer)
				checkAnswer(lease, test.want)
			}
		})
	}
}

func TestRuntimeDNSCacheSeparatesRetainedRootWrites(t *testing.T) {
	for _, detour := range []string{"a", "select"} {
		t.Run(detour, func(t *testing.T) {
			directory := t.TempDir()
			rootPath := filepath.Join(directory, "roots.pem")
			r3SourceWrite(t, rootPath, r3SourceRootPEM(t, 1))
			config := func(domain string) []byte {
				base := strings.Replace(string(runtimeTestConfig(1080, domain)),
					`{"type":"udp","tag":"resolver","server":"192.0.2.53"}`,
					fmt.Sprintf(`{"type":"tcp","tag":"resolver","server":"192.0.2.53","detour":%q},`+
						`{"type":"tcp","tag":"other","server":"192.0.2.54","detour":%q}`, detour, detour), 1)
				base = strings.Replace(base, `"log":`, fmt.Sprintf(`"experimental":{"cache_file":{"enabled":true,"path":%q,"store_dns":true}},"log":`, filepath.Join(directory, "cache.db")), 1)
				return r3SourceRootConfig(t, []byte(base), rootPath)
			}
			server := newRuntimeDNSWireServer(t, nil)
			setAnswer := func(outbound *runtimeTestSocks, answer string) {
				outbound.dialHook = func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
					return server.dial(ctx, answer)
				}
			}
			query := func(lease adapter.RuntimeLease, name, want string) {
				t.Helper()
				ctx := adapter.ContextWithRuntimeLease(runtimeTestContext(t), lease)
				response, err := lease.View().DNSRouter().Exchange(ctx, new(mdns.Msg).SetQuestion(name, mdns.TypeA), adapter.DNSQueryOptions{})
				require.NoError(t, err)
				require.Len(t, response.Answer, 1)
				require.Equal(t, want, response.Answer[0].(*mdns.A).A.String())
			}
			committed := make(chan RuntimeIdentity, 8)
			f := r3SourceFixture(t, config("before.test"), nil, func(id RuntimeIdentity, _ []byte) error { committed <- id; return nil }, true)
			setAnswer(f.object(t, "a", 0), "192.0.2.10")
			initialLease, initial := f.acquire(t)
			query(initialLease, "cached.test.", "192.0.2.10")
			_, edit := f.plan(t, config("after.test"))
			runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), edit))
			initialLease.Release()
			oldLease, old := f.acquire(t)
			oldID := old.componentIDs["dns-router"]
			require.Equal(t, initial.componentIDs["dns-router"], oldID, "unrelated routing edit must retain persistent DNS")
			oldDNS := runtimeTestResource(t, f, oldID)

			producer := runtimeTestProducer(t, f)
			oldRevision := producer.rootStore.RuntimeRevision()
			r3SourceWrite(t, rootPath, r3SourceRootPEM(t, 2))
			waitRetryState(t, f.box.runtime, func() bool { return producer.rootStore.RuntimeRevision() > oldRevision })
			producer.signal()
			r3SourceCommit(t, committed, old.identity.Revision+1)
			r3SourceSettled(t, f)
			setAnswer(f.object(t, "a", 1), "192.0.2.20")
			currentLease, current := f.acquire(t)

			// Report both failures on the unchanged baseline: an aliased router
			// and, when it was replaced, the old router flushing into its namespace.
			query(oldLease, "retained.test.", "192.0.2.10")
			oldLease.Release()
			if current.componentIDs["dns-router"] == oldID {
				t.Error("persistent DNS router was retained through a root refresh")
			} else {
				require.NoError(t, oldDNS.owner.WaitClosed(runtimeTestContext(t)))
			}
			query(currentLease, "retained.test.", "192.0.2.20")
			query(currentLease, "cached.test.", "192.0.2.20")
		})
	}
}

func TestRuntimeHTTPSKeepsCarrierForUnchangedSelectorPath(t *testing.T) {
	t.Run("sole-resolver", func(t *testing.T) { runtimeTestHTTPSKeepsCarrier(t, false, false) })
	t.Run("explicit-bootstrap", func(t *testing.T) { runtimeTestHTTPSKeepsCarrier(t, true, false) })
	t.Run("captured-resolver", func(t *testing.T) { runtimeTestHTTPSKeepsCarrier(t, false, true) })
}

type runtimeTestCloseBarrier struct{ *runtimeTestBarrier }

func (b runtimeTestCloseBarrier) Close() error { b.block(); return nil }

func runtimeTestHTTPSKeepsCarrier(t *testing.T, bootstrap, captured bool) {
	t.Helper()
	var connections atomic.Int32
	var heldDial atomic.Pointer[runtimeTestBarrier]
	var paths sync.Map
	heldQueries := map[string]*runtimeTestBarrier{
		"membership.fixture.":  newRuntimeTestBarrier(),
		"selection.fixture.":   newRuntimeTestBarrier(),
		"in-place.fixture.":    newRuntimeTestBarrier(),
		"replacement.fixture.": newRuntimeTestBarrier(),
		"wrapper.fixture.":     newRuntimeTestBarrier(),
		"nested.fixture.":      newRuntimeTestBarrier(),
		"cohort.fixture.":      newRuntimeTestBarrier(),
	}
	defer func() {
		for _, hold := range heldQueries {
			hold.open()
		}
	}()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		var query mdns.Msg
		value, seen := paths.Load(r.RemoteAddr)
		if err != nil || query.Unpack(raw) != nil || !seen || r.ProtoMajor != 2 || len(query.Question) != 1 {
			http.Error(w, "invalid DoH request or unknown socket", http.StatusBadRequest)
			return
		}
		if hold := heldQueries[query.Question[0].Name]; hold != nil {
			hold.block()
		}
		var response mdns.Msg
		response.SetReply(&query)
		ip := net.IPv4(198, 51, 100, 2)
		switch value {
		case "b":
			ip = net.IPv4(198, 51, 100, 3)
		case "c":
			ip = net.IPv4(198, 51, 100, 4)
		}
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET},
			A:   ip,
		}}
		payload, err := response.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", transport.MimeType)
		_, _ = w.Write(payload)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	target := M.ParseSocksaddr(server.Listener.Addr().String())
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "resolver.test"), func(o *runtimeTestSocks) error {
		if o.Tag() == "bad" {
			return errors.New("candidate outbound could not start")
		}
		o.dialHook = func(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
			if network == "udp" && addr.String() == "192.0.2.123:123" {
				return &runtimeResourceClockConn{closed: make(chan struct{})}, nil
			}
			if network != "tcp" || addr != target {
				return nil, errors.New("unexpected fixture destination")
			}
			if o.Tag() == "a" {
				if hold := heldDial.Swap(nil); hold != nil {
					hold.block()
				}
			}
			if !captured {
				source, _ := adapter.RuntimeResourceSourceFromContext(o.ctx)
				if own, err := outbound.ValidateRuntimeOwnedSession(ctx, source); !own || err != nil {
					return nil, errors.New("DoH dial did not own the exact egress")
				}
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, network, addr.String())
			if err == nil {
				connections.Add(1)
				paths.Store(conn.LocalAddr().String(), o.Tag())
			}
			return conn, err
		}
		return nil
	})
	transport.RegisterHTTPS(service.FromContext[adapter.DNSTransportRegistry](f.ctx).(*dns.TransportRegistry))
	tls := &option.OutboundTLSOptions{ServerName: target.AddrString(), Certificate: []string{string(pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: server.Certificate().Raw,
	}))}}
	https := &option.RemoteHTTPSDNSServerOptions{
		RemoteDNSServerOptions: option.RemoteDNSServerOptions{
			Server: target.AddrString(), ServerPort: target.Port, Detour: "select",
		},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: tls},
	}
	options.DNS.Servers = []option.DNSServerOptions{
		{Type: "https", Tag: "business", Options: https},
	}
	var resolverQueries *atomic.Int32
	if bootstrap {
		const dohHost = "doh.fixture.test"
		var resolverPort int
		resolverPort, resolverQueries = runtimeTestLoopbackDNS(t, dohHost)
		https.Server = dohHost
		https.DomainResolver = &option.DomainResolveOptions{Server: "bootstrap"}
		options.DNS.Servers = append(options.DNS.Servers, option.DNSServerOptions{
			Type: "udp", Tag: "bootstrap", Options: &option.RemoteDNSServerOptions{Server: "127.0.0.1", ServerPort: uint16(resolverPort)},
		})
	}
	options.DNS.Final = "business"
	options.DNS.DNSClientOptions.DisableCache = true
	if captured {
		options.Route.DefaultDomainResolver = &option.DomainResolveOptions{Server: "business"}
		options.Outbounds[2].Options.(*option.SelectorOutboundOptions).InterruptExistConnections = true
	}
	runtimeResourceNew(t, f, options)
	f.start(t)
	if bootstrap {
		runtimeTestPublishBootstrapPlatformClosure(t, f)
	}

	apply := func(intents ...RuntimeSelectorIntent) RuntimeConfigOperation {
		t.Helper()
		config := runtimeResourceEncode(t, f, options.Options)
		plan, err := f.box.PlanRuntimeConfigWithSelections(t.Context(), "actor-a", f.identity(), config, intents)
		if err != nil || !plan.Applicable || plan.ImpactConfirmationRequired || slices.ContainsFunc(plan.Impacts, func(impact RuntimeImpact) bool {
			return impact.ReconnectRequired
		}) {
			t.Fatalf("expected automatic apply: %+v, %v", plan, err)
		}
		return runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), RuntimeConfigApply{
			ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID,
			Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
		}))
	}
	ingress, _ := adapter.RuntimeDNSIngressFromContext(f.box.runtime.ctx)
	query := func(router adapter.DNSRouter, ctx context.Context, name string) (string, error) {
		msg, err := router.Exchange(ctx, new(mdns.Msg).SetQuestion(name, mdns.TypeA), adapter.DNSQueryOptions{})
		if err != nil {
			return "", err
		}
		if len(msg.Answer) != 1 {
			return "", errors.New("expected one wire reply")
		}
		return msg.Answer[0].(*mdns.A).A.String(), nil
	}
	assertWire := func(want string, dials int32) {
		t.Helper()
		answer, err := query(ingress, runtimeTestContext(t), "business.fixture.")
		if err != nil || answer != want || connections.Load() != dials {
			t.Fatalf("answer=%s dials=%d, want %s on connection %d: %v", answer, connections.Load(), want, dials, err)
		}
	}
	holdQuery := func(name, want string) func() {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			answer, err := query(ingress, t.Context(), name)
			if err == nil && answer != want {
				err = errors.New("the held query changed paths")
			}
			done <- err
		}()
		hold := heldQueries[name]
		runtimeTestWait(t, hold.entered, "held HTTP/2 query")
		return func() {
			t.Helper()
			hold.open()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-t.Context().Done():
				t.Fatal(t.Context().Err())
			}
		}
	}
	beforeLease, before := f.acquire(t)
	if captured {
		defer beforeLease.Release()
		selector, _ := before.outbounds.Outbound("select")
		block := newRuntimeTestBarrier()
		defer block.open()
		detach := selector.(adapter.OutboundGroup).AttachConnection(runtimeTestCloseBarrier{block})
		defer detach()
		assertWire("198.51.100.2", 1)
		finishHeld := holdQuery("in-place.fixture.", "198.51.100.2")
		changed, accepted, effect := selector.(interface {
			RuntimeSelect(string) (bool, bool, func())
		}).RuntimeSelect("b")
		if !changed || !accepted || effect == nil {
			t.Fatal("captured selector did not publish B")
		}
		// A B carrier opened even before the close effect must survive it.
		assertWire("198.51.100.3", 2)
		joined := make(chan struct{})
		go func() { defer close(joined); effect() }()
		defer func() { block.open(); runtimeTestWait(t, joined, "selector effect") }()
		runtimeTestWait(t, block.entered, "selector closing its previous connections")
		assertWire("198.51.100.3", 2)
		finishHeld()
		block.open()
		runtimeTestWait(t, joined, "selector effect")
		assertWire("198.51.100.3", 2)
		transport, _ := before.transports.Transport("business")
		transport.Reset()
		assertWire("198.51.100.3", 3)

		selectMember := func(tag string) {
			t.Helper()
			manager := f.box.Outbound().(*runtimeOutboundManager)
			if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), before.Identity(), "select", tag); !accepted || err != nil {
				t.Fatalf("in-place selection of %s rejected: %v", tag, err)
			}
		}
		selectMember("a")
		dial := newRuntimeTestBarrier()
		defer dial.open()
		heldDial.Store(dial)
		dialContext := runtimeTestContext(t)
		dialResult := make(chan error, 1)
		go func() {
			answer, err := query(ingress, dialContext, "dialing.fixture.")
			if err == nil && answer != "198.51.100.2" {
				err = errors.New("admitted A request changed paths")
			}
			dialResult <- err
		}()
		runtimeTestWait(t, dial.entered, "first A dial")
		selectMember("b")
		assertWire("198.51.100.3", 4)
		selectMember("a")
		assertWire("198.51.100.2", 5)
		dial.open()
		select {
		case err := <-dialResult:
			if err != nil {
				t.Fatal(err)
			}
		case <-dialContext.Done():
			t.Fatal(dialContext.Err())
		}
		assertWire("198.51.100.2", 6)
		return
	}
	group := options.Outbounds[2].Options.(*option.SelectorOutboundOptions)
	group.Default = "a"
	members := slices.Clone(group.Outbounds)
	outbounds := slices.Clone(options.Outbounds)
	add := func(tag string) {
		group.Outbounds = append(slices.Clone(members), tag)
		options.Outbounds = append(slices.Clone(outbounds), option.Outbound{
			Tag: tag, Type: C.TypeSOCKS,
			Options: &option.SOCKSOutboundOptions{Server: "192.0.2.4", ServerPort: 1080, Detour: "a"},
		})
	}
	remove := func() {
		group.Outbounds = slices.Clone(members)
		options.Outbounds = slices.Clone(outbounds)
	}
	assertWire("198.51.100.2", 1)
	if resolverQueries != nil && resolverQueries.Load() == 0 {
		t.Fatal("the HTTPS transport did not use its configured bootstrap resolver")
	}
	finishMembership := holdQuery("membership.fixture.", "198.51.100.2")
	add("c")
	if op := apply(); op.Active.Revision != before.identity.Revision+1 {
		t.Fatalf("unused member addition was not published: %+v", op)
	}
	assertWire("198.51.100.2", 1)
	remove()
	if op := apply(); op.Active.Revision != before.identity.Revision+2 {
		t.Fatalf("unused member removal was not published: %+v", op)
	}
	assertWire("198.51.100.2", 1)
	finishMembership()
	lease, after := f.acquire(t)
	if after.componentIDs["dns-transport:business"] != before.componentIDs["dns-transport:business"] ||
		after.componentIDs["outbound:select"] == before.componentIDs["outbound:select"] {
		t.Fatal("unused membership did not reuse the HTTPS owner independently of the selector")
	}
	lease.Release()

	finishSelection := holdQuery("selection.fixture.", "198.51.100.2")
	if op := apply(RuntimeSelectorIntent{Group: "select", Selected: "b", ExpectedSelectionPath: []string{"select", "a"}}); op.Active.Revision != after.identity.Revision+1 {
		t.Fatalf("transactional selection was not published: %+v", op)
	}
	assertWire("198.51.100.3", 2)
	finishSelection()
	lease, selected := f.acquire(t)
	b := runtimeTestResource(t, f, selected.componentIDs["outbound:b"])
	activeTransport, _ := selected.transports.Transport("business")
	activeTransport.Reset()
	assertWire("198.51.100.3", 3)

	// Existing queries with an older admission still dial its original path.
	answer, err := query(before.DNSRouter(), adapter.ContextWithRuntimeLease(runtimeTestContext(t), beforeLease), "previous.fixture.")
	if err != nil || answer != "198.51.100.2" {
		t.Fatalf("old admission selected the new path: %s, %v", answer, err)
	}
	assertWire("198.51.100.3", 4)
	beforeLease.Release()

	finishReplacement := holdQuery("replacement.fixture.", "198.51.100.3")
	options.Outbounds[1].Options.(*option.SOCKSOutboundOptions).ServerPort++
	if op := apply(); op.Active.Revision != selected.identity.Revision+1 {
		t.Fatalf("selected leaf change was not published: %+v", op)
	}
	lease.Release()
	assertWire("198.51.100.3", 5)
	finishReplacement()
	runtimeTestWait(t, b.owner.Closed(), "superseded selected egress")
	lease, selected = f.acquire(t)
	b = runtimeTestResource(t, f, selected.componentIDs["outbound:b"])

	manager := f.box.Outbound().(*runtimeOutboundManager)
	finishInPlace := holdQuery("in-place.fixture.", "198.51.100.3")
	if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), selected.Identity(), "select", "a"); !accepted || err != nil {
		t.Fatal("in-place selection rejected", err)
	}
	assertWire("198.51.100.2", 6)
	finishInPlace()
	if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), selected.Identity(), "select", "b"); !accepted || err != nil {
		t.Fatal("in-place selection rejected", err)
	}
	assertWire("198.51.100.3", 7)
	group.Outbounds = []string{"a"}
	options.Outbounds = slices.DeleteFunc(slices.Clone(outbounds), func(o option.Outbound) bool { return o.Tag == "b" })
	if op := apply(); op.Active.Revision != selected.identity.Revision+1 {
		t.Fatalf("selected member removal was not published: %+v", op)
	}
	lease.Release()
	runtimeTestWait(t, b.owner.Closed(), "removed selected egress")
	assertWire("198.51.100.2", 8)
	active := f.identity()
	add("bad")
	group.Outbounds = []string{"a", "bad"}
	options.Outbounds = slices.DeleteFunc(options.Outbounds, func(o option.Outbound) bool { return o.Tag == "b" })
	if op := apply(); (op.State != "ABORTING_UNAPPLIED" && op.State != "ABORTED_UNAPPLIED") || op.Active != active {
		t.Fatalf("candidate failure changed the live graph: %+v", op)
	}
	assertWire("198.51.100.2", 8)

	add("c")
	if op := apply(); op.Active.Revision != active.Revision+1 {
		t.Fatalf("wrapper was not published: %+v", op)
	}
	assertWire("198.51.100.2", 8)
	if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), f.identity().graphRevision(), "select", "c"); !accepted || err != nil {
		t.Fatal("selection of a member with a detour rejected", err)
	}
	assertWire("198.51.100.4", 9)
	assertWire("198.51.100.4", 9)
	finishWrapper := holdQuery("wrapper.fixture.", "198.51.100.4")
	previous := f.identity()
	if op := apply(RuntimeSelectorIntent{Group: "select", Selected: "b", ExpectedSelectionPath: []string{"select", "c"}}); op.Active.Revision != previous.Revision+1 {
		t.Fatalf("transactional switch from wrapper was not published: %+v", op)
	}
	assertWire("198.51.100.3", 10)
	finishWrapper()

	group.Outbounds = append(group.Outbounds, "nested")
	options.Outbounds = append(options.Outbounds, option.Outbound{
		Tag: "nested", Type: C.TypeSelector,
		Options: &option.SelectorOutboundOptions{Outbounds: []string{"c", "b"}, Default: "c"},
	})
	previous = f.identity()
	if op := apply(RuntimeSelectorIntent{Group: "select", Selected: "nested", ExpectedSelectionPath: []string{"select", "b"}}); op.Active.Revision != previous.Revision+1 {
		t.Fatalf("transactional switch to nested selector was not published: %+v", op)
	}
	assertWire("198.51.100.4", 11)
	assertWire("198.51.100.4", 11)
	if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), f.identity().graphRevision(), "nested", "b"); !accepted || err != nil {
		t.Fatal("in-place nested selection rejected", err)
	}
	assertWire("198.51.100.3", 12)

	finishNested := holdQuery("nested.fixture.", "198.51.100.3")
	previous = f.identity()
	if op := apply(RuntimeSelectorIntent{Group: "select", Selected: "a", ExpectedSelectionPath: []string{"select", "nested", "b"}}); op.Active.Revision != previous.Revision+1 {
		t.Fatalf("transactional switch from nested selector was not published: %+v", op)
	}
	assertWire("198.51.100.2", 13)
	finishNested()

	// The clock captures the selector and its members capture the clock.
	// Distinct outbound objects in this cohort share one resource lease.
	options.NTP = &option.NTPOptions{Enabled: true, Server: "192.0.2.123", Detour: "select"}
	previous = f.identity()
	if op := apply(); op.Active.Revision != previous.Revision+1 {
		t.Fatalf("shared NTP cohort was not published: %+v", op)
	}
	lease, cohort := f.acquire(t)
	cohortID := cohort.componentIDs["ntp"]
	if cohortID.Sequence == 0 || cohort.componentIDs["outbound:a"] != cohortID || cohort.componentIDs["outbound:b"] != cohortID {
		t.Fatal("fixture did not place both physical outbounds in the same NTP cohort")
	}
	a, _ := cohort.outbounds.Outbound("a")
	bOutbound, _ := cohort.outbounds.Outbound("b")
	if a == bOutbound {
		t.Fatal("expected distinct outbound instances")
	}
	lease.Release()
	assertWire("198.51.100.2", 14)
	finishCohort := holdQuery("cohort.fixture.", "198.51.100.2")
	if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), cohort.Identity(), "select", "b"); !accepted || err != nil {
		t.Fatal("selection inside shared cohort rejected", err)
	}
	assertWire("198.51.100.3", 15)
	finishCohort()
}

// A pure-domain rule set used by DNS rules is late-bound by tag in each query's
// admitted view: a content change replaces only the set and the route router,
// while each lease matches its own generation through the retained DNS router.
func TestRuntimeDNSRuleSetContentKeepsRouter(t *testing.T) {
	config := func(port int, domain string, ruleSet string) []byte {
		content := strings.Replace(string(runtimeTestConfig(port, domain)), `"final":"resolver"}`,
			`"final":"resolver","rules":[{"type":"logical","mode":"or","rules":[{"rule_set":"sites"}],"action":"predefined","answer":["hit. IN A 198.51.100.1"]},{"action":"predefined","answer":["miss. IN A 198.51.100.2"]}]}`, 1)
		return []byte(strings.Replace(content, `{"domain_suffix":["`+domain+`"]}`, ruleSet, 1))
	}
	sites := func(domain string) string { return `{"domain_suffix":["` + domain + `"]}` }
	f, options := newRuntimeTestConstruction(t, config(1080, "old.test", sites("old.test")), nil)
	runtimeResourceNew(t, f, options)
	f.start(t)
	// Publish once so the measured apply runs between two published generations.
	_, warm := f.plan(t, config(1081, "old.test", sites("old.test")))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), warm))
	oldLease, oldView := f.acquire(t)
	_, apply := f.plan(t, config(1081, "old.test", sites("new.test")))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), apply))
	newLease, newView := f.acquire(t)
	for name, id := range oldView.componentIDs {
		if replaced := newView.componentIDs[name] != id; replaced != (name == "rule-set:sites" || name == "route-router") {
			t.Fatalf("%s replaced=%t", name, replaced)
		}
	}
	answer := func(lease adapter.RuntimeLease, name string) string {
		t.Helper()
		ctx := runtimeTestContext(t)
		if lease != nil {
			ctx = adapter.ContextWithRuntimeLease(ctx, lease)
		}
		message := new(mdns.Msg)
		message.SetQuestion(name, mdns.TypeA)
		response, err := newView.DNSRouter().Exchange(ctx, message, adapter.DNSQueryOptions{})
		if err != nil || len(response.Answer) != 1 {
			t.Fatal(response, err)
		}
		return response.Answer[0].(*mdns.A).A.String()
	}
	for _, query := range []struct {
		lease adapter.RuntimeLease
		name  string
		want  string
	}{
		{oldLease, "a.old.test.", "198.51.100.1"},
		{oldLease, "a.new.test.", "198.51.100.2"},
		{newLease, "a.new.test.", "198.51.100.1"},
		{newLease, "a.old.test.", "198.51.100.2"},
		{nil, "b.new.test.", "198.51.100.1"},
	} {
		if got := answer(query.lease, query.name); got != query.want {
			t.Fatalf("%s: %s, want %s", query.name, got, query.want)
		}
	}
	addresses, err := newView.DNSRouter().Lookup(adapter.ContextWithRuntimeLease(runtimeTestContext(t), newLease), "c.new.test", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
	if err != nil || len(addresses) != 1 || addresses[0].String() != "198.51.100.1" {
		t.Fatal("lookup did not match the admitted view's rule set", addresses, err)
	}
	// Keep DNS dependencies for referenced sets, not route-only predicates.
	router := func(content []byte) runtimeNodeOptions {
		t.Helper()
		options, err := json.UnmarshalExtendedContext[option.Options](f.ctx, content)
		if err != nil {
			t.Fatal(err)
		}
		_, configs, err := runtimeConfigNodes(f.ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		return configs["dns-router"]
	}
	base := string(config(1081, "old.test", sites("new.test")))
	current := router([]byte(base))
	for _, equivalent := range []string{
		strings.Replace(base, `"rule_set":[`, `"rule_set":[{"type":"inline","tag":"unused","rules":[{"domain":"extra.test"}]},`, 1),
		strings.Replace(base, `"dns":{`, `"dns":{"cache_capacity":512,`, 1),
		strings.Replace(base, `"dns":{`, `"dns":{"independent_cache":true,`, 1),
	} {
		if router([]byte(equivalent)).node.Fingerprint != current.node.Fingerprint {
			t.Error("unrelated rule set or equivalent cache option replaced DNS", equivalent)
		}
	}
	if slices.Contains(current.node.Dependencies, "rule-set:sites") {
		t.Fatal("pure-domain set remained a DNS router dependency")
	}
	withPlatform := config(1081, "old.test", `{"domain":["new.test"],"process_path":["/bin/example"],"wifi_ssid":["office"]}`)
	withIP := config(1081, "old.test", sites("new.test")+`,{"ip_cidr":["192.0.2.0/24"]}`)
	for _, content := range [][]byte{withIP, withPlatform} {
		if !slices.Contains(router(content).node.Dependencies, "rule-set:sites") {
			t.Fatalf("missing DNS dependency for %s", content)
		}
		routeOnly := strings.Replace(string(content), `{"rule_set":"sites"}`, `{"domain":"dns-only.test"}`, 1)
		if slices.Contains(router([]byte(routeOnly)).node.Dependencies, "rule-set:sites") {
			t.Fatalf("unexpected DNS dependency for %s", routeOnly)
		}
	}
	removed := strings.Replace(string(config(1081, "old.test", sites("new.test"))), `{"type":"inline","tag":"sites","rules":[{"domain_suffix":["new.test"]}]}`, `{"type":"inline","tag":"other","rules":[{"domain_suffix":["new.test"]}]}`, 1)
	if router([]byte(removed)).node.Fingerprint == current.node.Fingerprint {
		t.Fatal("removing a late-bound set kept the DNS router fingerprint")
	}

	lookupOptions := adapter.DNSQueryOptions{UseRules: true, Strategy: C.DomainStrategyIPv4Only}
	var preparedAddresses, retainedAddresses []netip.Addr
	f.setConstructorHook(func(member *runtimeTestSocks) error {
		if member.Tag() == "a" {
			member.startHook = func(stage adapter.StartStage) error {
				if stage != adapter.StartStatePostStart {
					return nil
				}
				dialDNS := service.FromContext[adapter.DNSRouter](member.ctx)
				var err error
				preparedAddresses, err = dialDNS.Lookup(member.ctx, "a.staged.test", lookupOptions)
				if err != nil {
					return err
				}
				ctx := adapter.ContextWithRuntimeLease(member.ctx, newLease)
				retainedAddresses, err = dialDNS.Lookup(ctx, "a.staged.test", lookupOptions)
				return err
			}
		}
		return nil
	})
	_, staged := f.plan(t, config(1082, "old.test", sites("staged.test")))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), staged))
	publishedLease, publishedView := f.acquire(t)
	require.Same(t, newView.DNSRouter(), publishedView.DNSRouter())
	require.Equal(t, "198.51.100.2", answer(newLease, "a.staged.test."))
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.2")}, retainedAddresses)
	require.Equal(t, "198.51.100.1", answer(publishedLease, "a.staged.test."))
	require.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.1")}, preparedAddresses, "candidate startup lookup used the previous rule set")
}

func TestRuntimeRoutedUDPSurvivesLateBoundDNSRetirement(t *testing.T) {
	wire := newRuntimeDNSWireServer(t, nil)
	var switched atomic.Bool
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "resolver.test"), func(outbound *runtimeTestSocks) error {
		answer := "127.0.0.1"
		if switched.Load() {
			answer = "127.0.0.2"
		}
		outbound.dialHook = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if network != "tcp" {
				t.Errorf("DNS did not use TCP: %s", network)
			}
			return wire.dial(ctx, answer)
		}
		return nil
	})
	server := &option.RemoteDNSServerOptions{Server: "127.0.0.1", Detour: "select"}
	options.DNS.Servers = []option.DNSServerOptions{
		{Type: "tcp", Tag: "fixture", Options: server},
		{Type: "udp", Tag: "bootstrap", Options: &option.RemoteDNSServerOptions{Server: "192.0.2.1"}},
	}
	options.DNS.Final = "fixture"
	options.Route.Final = "d"
	options.Outbounds = append(options.Outbounds, option.Outbound{Type: C.TypeDirect, Tag: "d", Options: &option.DirectOutboundOptions{
		DialerOptions: option.DialerOptions{DomainResolver: &option.DomainResolveOptions{Mode: option.DomainResolverModeRules}},
	}})
	runtimeResourceNew(t, f, options)
	f.start(t)
	runtimeTestPublishBootstrapPlatformClosure(t, f)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), udp.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	source := netip.MustParseAddrPort("192.0.2.10:1234")
	var verdict tun.FlowVerdict
	defer verdict.Release()
	handler := runtimeTestPortHandler{judge: func(_ uint8, source, destination netip.AddrPort, _ []byte) tun.FlowVerdict {
		candidate := adapter.JudgeFlow(f.box.Router(), adapter.InboundContext{}, uint8(header.ICMPv4ProtocolNumber), source, destination, nil)
		// Use the direct port tracker with an unsupported address-family
		// rewrite to exercise the dispatcher's UDP port-to-socket fallback.
		candidate.Destination = netip.AddrPortFrom(netip.IPv6Loopback(), destination.Port())
		var cloneErr error
		verdict, cloneErr = candidate.CloneForDelivery()
		if cloneErr != nil {
			t.Error(cloneErr)
		}
		return candidate
	}}
	dispatcher := tun.NewForwardDispatcher(handler, nil, logger.NOP(), tun.UDPNatOptions{}, 0)
	defer dispatcher.Close()
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: source.Addr(), DstAddr: address.Addr(),
	})
	header.UDP(ip.Payload()).Encode(&header.UDPFields{SrcPort: source.Port(), DstPort: address.Port(), Length: header.UDPMinimumSize})
	if dispatcher.NewStage(nil).Dispatch(packet) || verdict.Action != tun.ActionFlow || verdict.NewTracker == nil {
		t.Fatal("unsupported port did not leave a fallback socket verdict")
	}
	// The Go UDP stack attaches that tracker to its socket before routing.
	tracker := verdict.NewTracker()
	tracker.AttachFlow(new(tun.GoPacketConn))
	defer tracker.CloseFlow(tun.FlowCloseFinished)
	ctx := verdict.BindContext(t.Context())
	lease, _ := adapter.RuntimeLeaseFromContext(ctx)
	old := lease.View().(*runtimeView)
	lateTransport := runtimeTestResource(t, f, old.componentIDs["dns-transport:fixture"])
	switched.Store(true)
	options.Outbounds[0].Options.(*option.SOCKSOutboundOptions).ServerPort++
	_, request := f.plan(t, runtimeResourceEncode(t, f, options.Options))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), request))
	query := new(mdns.Msg)
	query.SetQuestion("fallback.fixture.", mdns.TypeA)
	reply, err := old.DNSRouter().Exchange(ctx, query, adapter.DNSQueryOptions{})
	if err != nil || len(reply.Answer) != 1 || reply.Answer[0].(*mdns.A).A.String() != "127.0.0.1" {
		t.Fatalf("fallback socket lost its admitted DNS view before routing: %v, %v", reply, err)
	}
	destination := M.Socksaddr{Fqdn: "flow.fixture", Port: address.Port()}
	left, peer := net.Pipe()
	defer peer.Close()
	closed := make(chan struct{})
	f.box.Router().RoutePacketConnectionEx(ctx, bufio.NewUnbindPacketConnWithAddr(left, destination), adapter.InboundContext{
		Source: M.SocksaddrFromNetIP(source), Destination: destination,
	}, func(error) { close(closed) })
	roundTrip := func(sent byte) {
		t.Helper()
		deadline, _ := runtimeTestContext(t).Deadline()
		_ = udp.SetDeadline(deadline)
		_ = peer.SetDeadline(deadline)
		write := make(chan error, 1)
		go func() { _, err := peer.Write([]byte{sent}); write <- err }()
		var payload [1]byte
		n, sender, err := udp.ReadFromUDP(payload[:])
		if err != nil || n != 1 || payload[0] != sent {
			t.Fatalf("direct UDP upload: %q, %v", payload, err)
		}
		if err = <-write; err != nil {
			t.Fatal(err)
		}
		if _, err = udp.WriteToUDP([]byte{sent + 1}, sender); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(peer, payload[:]); err != nil || payload[0] != sent+1 {
			t.Fatalf("direct UDP reply: %q, %v", payload, err)
		}
	}
	runtimeTestWait(t, lateTransport.owner.Closed(), "late-bound DNS transport retirement")
	roundTrip('b')
	query = new(mdns.Msg)
	query.SetQuestion("after.fixture.", mdns.TypeA)
	if _, err = old.DNSRouter().Exchange(ctx, query, adapter.DNSQueryOptions{}); !errors.Is(err, runtimegraph.ErrResourceNotMember) {
		t.Fatalf("pruned view attempted to reroute its old DNS request: %v", err)
	}
	active, view := f.acquire(t)
	defer active.Release()
	if old.DNSRouter() != view.DNSRouter() {
		t.Fatal("changing a late-bound transport replaced its stable receiver")
	}
	reply, err = view.DNSRouter().Exchange(adapter.ContextWithRuntimeLease(runtimeTestContext(t), active), query, adapter.DNSQueryOptions{})
	if err != nil || len(reply.Answer) != 1 || reply.Answer[0].(*mdns.A).A.String() != "127.0.0.2" {
		t.Fatalf("current DNS query selected the wrong wire target: %v, %v", reply, err)
	}
	_ = peer.Close()
	runtimeTestWait(t, closed, "direct UDP flow completion")
}

func runtimeTestDNSOptionsReplace(t *testing.T, detour string) {
	// Register before Box/lease cleanup. Only production closes the clients;
	// this fixture subsequently seals and joins its server-side workers.
	wireServer := newRuntimeDNSWireServer(t, nil)
	var dialed atomic.Pointer[context.Context]
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "resolver.test"), func(o *runtimeTestSocks) error {
		o.dialHook = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if network != "tcp" {
				t.Errorf("DNS did not use TCP: %s", network)
			}
			dialed.Store(&ctx)
			return wireServer.dial(ctx, destination.AddrString())
		}
		return nil
	})
	server := &option.RemoteDNSServerOptions{Server: "192.0.2.53", Detour: detour}
	options.DNS.Servers = []option.DNSServerOptions{{Type: "tcp", Tag: "fixture", Options: server}, {Type: "udp", Tag: "bootstrap", Options: &option.RemoteDNSServerOptions{Server: "192.0.2.1"}}}
	options.DNS.Final = "fixture"
	runtimeResourceNew(t, f, options)
	f.start(t)
	// Publish once so the measured apply runs between two published generations.
	options.Outbounds[1].Options.(*option.SOCKSOutboundOptions).ServerPort++
	_, warm := f.plan(t, runtimeResourceEncode(t, f, options.Options))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), warm))
	oldLease, oldView := f.acquire(t)
	oldTransport, ok := oldView.DNSTransportManager().Transport("fixture")
	if !ok {
		t.Fatal("production DNS transport missing")
	}
	query := func(lease adapter.RuntimeLease, transport adapter.DNSTransport, want string) {
		t.Helper()
		message := new(mdns.Msg)
		message.SetQuestion("target.fixture.", mdns.TypeA)
		response, err := transport.Exchange(adapter.ContextWithRuntimeLease(runtimeTestContext(t), lease), message)
		if err != nil {
			t.Fatal(err)
		}
		if len(response.Answer) != 1 || response.Answer[0].(*mdns.A).A.String() != want {
			t.Fatalf("wire query reached the wrong target: %v, want %s", response.Answer, want)
		}
	}
	// A reset pool must dial again, under the transport that served the query.
	// A call without a graph lease admits current.
	routed := func(view adapter.RuntimeView, lease adapter.RuntimeLease, name string, want adapter.DNSTransport, id adapter.RuntimeResourceID) {
		t.Helper()
		want.Reset()
		dialed.Store(nil)
		message := new(mdns.Msg)
		message.SetQuestion(name, mdns.TypeA)
		ctx := runtimeTestContext(t)
		if lease != nil {
			ctx = adapter.ContextWithRuntimeLease(ctx, lease)
		}
		if _, err := view.DNSRouter().Exchange(ctx, message, adapter.DNSQueryOptions{}); err != nil {
			t.Fatal(err)
		}
		dial := dialed.Load()
		if dial == nil {
			t.Fatal("router query did not reach the expected transport")
		}
		// The pool dials in the operation or its owning transport's context.
		source, owned := adapter.RuntimeResourceSourceFromContext(*dial)
		if _, retained := adapter.RuntimeResourceLeaseFromContext(*dial, id); !retained && (!owned || source.ID() != id) {
			t.Fatal("router query used a transport outside its admitted view")
		}
	}
	query(oldLease, oldTransport, "192.0.2.53")
	wireServer.waitProbe(t, "192.0.2.53")
	routed(oldView, oldLease, "old.fixture.", oldTransport, oldView.componentIDs["dns-transport:fixture"])
	// A real unrelated publication must reuse the unchanged DNS router. Only
	// a group detour replaces the transport with the group.
	options.Outbounds[1].Options.(*option.SOCKSOutboundOptions).ServerPort++
	_, unchanged := f.plan(t, runtimeResourceEncode(t, f, options.Options))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), unchanged))
	stableLease, stableView := f.acquire(t)
	stableTransport, _ := stableView.DNSTransportManager().Transport("fixture")
	if stableView.DNSRouter() != oldView.DNSRouter() || stableView.componentIDs["dns-router"] != oldView.componentIDs["dns-router"] {
		t.Fatal("unrelated publication replaced the DNS router")
	}
	lateBound := detour == "select"
	if lateBound == (stableTransport == oldTransport) || lateBound == (stableView.componentIDs["dns-transport:fixture"] == oldView.componentIDs["dns-transport:fixture"]) {
		t.Fatal("DNS transport allocation does not follow its detour closure")
	}
	query(stableLease, stableTransport, "192.0.2.53")
	query(stableLease, stableTransport, "192.0.2.53")
	routed(stableView, stableLease, "stable.fixture.", stableTransport, stableView.componentIDs["dns-transport:fixture"])
	routed(stableView, nil, "admitted.fixture.", stableTransport, stableView.componentIDs["dns-transport:fixture"])
	routed(oldView, oldLease, "retained.fixture.", oldTransport, oldView.componentIDs["dns-transport:fixture"])
	server.Server = "192.0.2.54"
	_, change := f.plan(t, runtimeResourceEncode(t, f, options.Options))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), change))
	newLease, newView := f.acquire(t)
	newTransport, _ := newView.DNSTransportManager().Transport("fixture")
	if newTransport == oldTransport || newView.componentIDs["dns-transport:fixture"] == oldView.componentIDs["dns-transport:fixture"] {
		t.Fatal("changed DNS options reused the old transport")
	}
	query(newLease, newTransport, "192.0.2.54")
	wireServer.waitProbe(t, "192.0.2.54")
	query(oldLease, oldTransport, "192.0.2.53")
	oldResource := runtimeTestResource(t, f, oldView.componentIDs["dns-transport:fixture"])
	select {
	case <-oldResource.owner.Closed():
		t.Fatal("old graph lease lost the original DNS transport")
	default:
	}
	stableLease.Release()
	oldLease.Release()
	runtimeTestWait(t, oldResource.owner.Closed(), "released old DNS transport")
}

// Outbound dialers capture the stable dial DNS gateway: constructors validate
// resolver policies against the candidate router, a DNS rule change keeps the
// dialer, and removing a policy it uses is rejected before apply.
func TestRuntimeDNSRuleChangeKeepsPolicyDialer(t *testing.T) {
	config := func(rules string) []byte {
		content := strings.Replace(string(runtimeTestConfig(1080, "policy.test")), `"server":"192.0.2.1"`, `"server":"a.policy.test","domain_resolver":{"mode":"rules","policy":"p"}`, 1)
		return []byte(strings.Replace(content, `"final":"resolver"}`, `"final":"resolver","rules":[`+rules+`]}`, 1))
	}
	policy := `{"resolver_policy":"p","action":"respond","mode":"fallback","fallback_rcode":"SERVFAIL"}`
	other := `{"domain":["other.test"],"action":"predefined","rcode":"NXDOMAIN"}`
	f, options := newRuntimeTestConstruction(t, config(policy), nil)
	runtimeResourceNew(t, f, options)
	f.start(t)
	_, before := f.acquire(t)
	_, apply := f.plan(t, config(other+","+policy))
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), apply))
	_, after := f.acquire(t)
	if after.componentIDs["dns-router"] == before.componentIDs["dns-router"] || after.componentIDs["outbound:a"] != before.componentIDs["outbound:a"] {
		t.Fatal("DNS rule change did not replace only the router")
	}
	removal, err := f.box.planRuntimeConfig(context.Background(), "actor-a", f.identity(), config(other))
	if err == nil && removal.Applicable {
		t.Fatal("removing a used resolver policy was applicable", removal)
	}
}

func TestRuntimeHTTPSFollowsNestedURLTestWinner(t *testing.T) {
	t.Run("late-bound", func(t *testing.T) { runtimeTestHTTPSFollowsNestedURLTestWinner(t, false) })
	t.Run("captured", func(t *testing.T) { runtimeTestHTTPSFollowsNestedURLTestWinner(t, true) })
}

func TestRuntimeURLTestPreservesUnchangedNetworkDNS(t *testing.T) {
	for _, stableNetwork := range []string{N.NetworkUDP, N.NetworkTCP} {
		t.Run(stableNetwork, func(t *testing.T) {
			changedNetwork := N.NetworkTCP
			if stableNetwork == N.NetworkTCP {
				changedNetwork = N.NetworkUDP
			}
			probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(probe.Close)
			probeAddr := M.ParseSocksaddr(probe.Listener.Addr().String())
			reply := newRuntimeTestBarrier()
			started := make(chan struct{})
			origin := &mdns.Server{
				NotifyStartedFunc: func() { close(started) },
				Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, request *mdns.Msg) {
					reply.block()
					_ = w.WriteMsg(new(mdns.Msg).SetReply(request))
				}),
			}
			var address net.Addr
			if stableNetwork == N.NetworkUDP {
				socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
				require.NoError(t, err)
				origin.PacketConn, address = socket, socket.LocalAddr()
			} else {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				origin.Listener, address = listener, listener.Addr()
			}
			done := make(chan error, 1)
			go func() { done <- origin.ActivateAndServe() }()
			t.Cleanup(func() {
				require.NoError(t, origin.ShutdownContext(runtimeTestContext(t)))
				require.NoError(t, <-done)
			})
			defer reply.open()
			runtimeTestWait(t, started, "DNS origin startup")
			target := M.ParseSocksaddr(address.String())
			var useB atomic.Bool
			f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "resolver.test"), func(o *runtimeTestSocks) error {
				o.dialHook = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
					if destination == probeAddr && network == N.NetworkTCP && useB.Load() != (o.Tag() == "b") {
						return nil, errors.New("fixture probe unavailable")
					}
					if destination == target && network == stableNetwork && o.Tag() != "b" {
						return nil, errors.New("DNS reached the wrong outbound")
					}
					return (&net.Dialer{}).DialContext(ctx, network, destination.String())
				}
				return nil
			})
			group.RegisterURLTest(service.FromContext[adapter.OutboundRegistry](f.ctx).(*outbound.Registry))
			options.Outbounds[0].Options.(*option.SOCKSOutboundOptions).Network = option.NetworkList(changedNetwork)
			options.Outbounds = append(options.Outbounds, option.Outbound{Tag: "auto", Type: C.TypeURLTest, Options: &option.URLTestOutboundOptions{
				Outbounds: []string{"a", "b"}, URL: probe.URL,
			}})
			options.DNS.Servers[0].Type = stableNetwork
			options.DNS.Servers[0].Options = &option.RemoteDNSServerOptions{Server: target.AddrString(), ServerPort: target.Port, Detour: "auto"}
			options.DNS.DisableCache = true
			runtimeResourceNew(t, f, options)
			f.start(t)
			lease, view := f.acquire(t)
			defer lease.Release()
			raw, _ := view.outbounds.Outbound("auto")
			auto := raw.(*group.URLTest)
			measured := func(want string) {
				t.Helper()
				require.Eventually(t, func() bool {
					results, err := auto.URLTest(runtimeTestContext(t))
					_, ok := results[want]
					return err == nil && ok
				}, 5*time.Second, time.Millisecond)
				require.Equal(t, want, auto.Selected(changedNetwork).Tag())
				require.Equal(t, "b", auto.Selected(stableNetwork).Tag())
				t.Logf("native URLTest selected %s=%s, %s=b", changedNetwork, want, stableNetwork)
			}
			measured("a")
			old, err := auto.DialContext(runtimeTestContext(t), changedNetwork, probeAddr)
			require.NoError(t, err)
			defer old.Close()
			ingress, _ := adapter.RuntimeDNSIngressFromContext(f.box.runtime.ctx)
			query := make(chan error, 1)
			go func() {
				_, err := ingress.Exchange(runtimeTestContext(t), new(mdns.Msg).SetQuestion("held.fixture.", mdns.TypeA), adapter.DNSQueryOptions{})
				query <- err
			}()
			runtimeTestWait(t, reply.entered, "unchanged outbound's in-flight DNS query")
			useB.Store(true)
			measured("b")
			require.ErrorIs(t, old.SetReadDeadline(time.Now()), net.ErrClosed)
			reply.open()
			require.NoError(t, <-query, "in-flight %s DNS on unchanged B", stableNetwork)
		})
	}
}

func runtimeTestHTTPSFollowsNestedURLTestWinner(t *testing.T, captured bool) {
	t.Helper()
	var paths sync.Map
	var useB, heldA atomic.Bool
	closeA, responseA := newRuntimeTestBarrier(), newRuntimeTestBarrier()
	closedA := make(chan struct{})
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(probe.Close)
	probeAddr := M.ParseSocksaddr(probe.Listener.Addr().String())
	type arrival struct{ name, source, tag string }
	arrivals := make(chan arrival, 8)
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		var message mdns.Msg
		tag, seen := paths.Load(r.RemoteAddr)
		if err != nil || message.Unpack(raw) != nil || len(message.Question) != 1 || !seen || r.ProtoMajor != 2 {
			http.Error(w, "invalid HTTP/2 DNS request", http.StatusBadRequest)
			return
		}
		name := message.Question[0].Name
		arrivals <- arrival{name, r.RemoteAddr, tag.(string)}
		if name == "held.fixture." {
			responseA.block()
		}
		var reply mdns.Msg
		reply.SetReply(&message)
		wire, _ := reply.Pack()
		w.Header().Set("Content-Type", transport.MimeType)
		_, _ = w.Write(wire)
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)
	target := M.ParseSocksaddr(origin.Listener.Addr().String())
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "resolver.test"), func(o *runtimeTestSocks) error {
		o.dialHook = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
			if (dest == probeAddr && useB.Load() != (o.Tag() == "b")) || (dest != probeAddr && dest != target) {
				return nil, errors.New("fixture destination unavailable")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, network, dest.String())
			if err == nil && dest == target {
				paths.Store(conn.LocalAddr().String(), o.Tag())
				if o.Tag() == "a" && heldA.CompareAndSwap(false, true) {
					conn = &runtimeTestHeldCloseConn{Conn: conn, barrier: closeA, closed: closedA}
				}
			}
			return conn, err
		}
		return nil
	})
	transport.RegisterHTTPS(service.FromContext[adapter.DNSTransportRegistry](f.ctx).(*dns.TransportRegistry))
	group.RegisterURLTest(service.FromContext[adapter.OutboundRegistry](f.ctx).(*outbound.Registry))
	options.Outbounds[2].Options = &option.SelectorOutboundOptions{Outbounds: []string{"a", "b", "auto"}, Default: "auto"}
	options.Outbounds = append(options.Outbounds,
		option.Outbound{Tag: "auto", Type: C.TypeSelector, Options: &option.SelectorOutboundOptions{Outbounds: []string{"auto-test", "a", "b"}, Default: "auto-test"}},
		option.Outbound{Tag: "auto-test", Type: C.TypeURLTest, Options: &option.URLTestOutboundOptions{Outbounds: []string{"a", "b"}, URL: probe.URL}},
	)
	options.DNS.Servers = []option.DNSServerOptions{{Type: "https", Tag: "business", Options: &option.RemoteHTTPSDNSServerOptions{
		RemoteDNSServerOptions: option.RemoteDNSServerOptions{Server: target.AddrString(), ServerPort: target.Port, Detour: "select"},
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
			ServerName: target.AddrString(), Certificate: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw}))},
		}},
	}}}
	options.DNS.Final, options.DNS.DNSClientOptions.DisableCache = "business", true
	if captured {
		options.Route.DefaultDomainResolver = &option.DomainResolveOptions{Server: "business"}
	}
	runtimeResourceNew(t, f, options)
	defer closeA.open()
	defer responseA.open()
	f.start(t)
	lease, view := f.acquire(t)
	defer lease.Release()
	ingress, _ := adapter.RuntimeDNSIngressFromContext(f.box.runtime.ctx)
	raw, _ := view.outbounds.Outbound("auto-test")
	auto := raw.(*group.URLTest)
	waitWinner := func(want string) {
		t.Helper()
		require.Eventually(t, func() bool {
			tags, _ := auto.References()
			return len(tags) > 0 && tags[0] == want
		}, 5*time.Second, time.Millisecond)
	}
	query := func(ctx context.Context, name string) error {
		_, err := ingress.Exchange(ctx, new(mdns.Msg).SetQuestion(name, mdns.TypeA), adapter.DNSQueryOptions{})
		return err
	}
	read := func(name, tag string) string {
		t.Helper()
		select {
		case seen := <-arrivals:
			t.Logf("HTTP/2 %s at %s from %s", seen.name, seen.tag, seen.source)
			require.Equal(t, name, seen.name)
			require.Equal(t, tag, seen.tag)
			return seen.source
		case <-time.After(5 * time.Second):
			t.Fatalf("missing HTTP/2 query %s", name)
			return ""
		}
	}
	wire := func(name, tag string) string {
		t.Helper()
		require.NoError(t, query(runtimeTestContext(t), name))
		return read(name, tag)
	}
	ctx := runtimeTestContext(t)
	waitWinner("a")
	initial := wire("initial.fixture.", "a")
	held := make(chan error, 1)
	go func() { held <- query(ctx, "held.fixture.") }()
	require.Equal(t, initial, read("held.fixture.", "a"))
	useB.Store(true)
	go func() { _, _ = auto.URLTest(ctx) }()
	runtimeTestWait(t, closeA.entered, "A socket close")
	waitWinner("b")
	t.Log("native URLTest published B while A was closing")
	current := wire("during-close.fixture.", "b")
	responseA.open()
	require.NoError(t, <-held)
	closeA.open()
	runtimeTestWait(t, closedA, "old socket shutdown")
	require.Equal(t, current, wire("steady.fixture.", "b"))
	require.Eventually(t, func() bool {
		measured, err := auto.URLTest(ctx)
		_, testedB := measured["b"]
		return err == nil && testedB
	}, 5*time.Second, time.Millisecond)
	require.Equal(t, current, wire("same-winner.fixture.", "b"))
	useB.Store(false)
	go func() { _, _ = auto.URLTest(ctx) }()
	waitWinner("a")
	require.NotEqual(t, initial, wire("returned.fixture.", "a"))
}

type runtimeTestHeldCloseConn struct {
	net.Conn
	barrier *runtimeTestBarrier
	closed  chan struct{}
	once    sync.Once
}

func (c *runtimeTestHeldCloseConn) Close() error {
	c.barrier.block()
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

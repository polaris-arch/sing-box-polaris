package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxCertificate "github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	mdns "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// These fixtures use Box.New and the production constructors, managers, stages,
// planner, publisher and owners. Only the platform boundary and observation of
// the otherwise lifecycle-free SOCKS object are supplied by the test. No dial
// or packet exchange is issued. On Windows, the real NetworkManager starts
// and closes the native power listener; failures remain test failures.
type runtimeTestPlatform struct{ adapter.PlatformInterface }

type runtimeTestPortHandler struct {
	tun.Handler
	judge func(uint8, netip.AddrPort, netip.AddrPort, []byte) tun.FlowVerdict
}

func (h runtimeTestPortHandler) JudgeFlow(network uint8, source, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return h.judge(network, source, destination, firstPacket)
}

func (*runtimeTestPlatform) UsePlatformAutoRedirect() bool { return false }
func (*runtimeTestPlatform) UsePlatformInterface() bool    { return false }

func (*runtimeTestPlatform) Initialize(adapter.NetworkManager) error  { return nil }
func (*runtimeTestPlatform) UsePlatformDefaultInterfaceMonitor() bool { return true }
func (*runtimeTestPlatform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return nil
}
func (*runtimeTestPlatform) UsePlatformNetworkInterfaces() bool                     { return true }
func (*runtimeTestPlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) { return nil, nil }
func (*runtimeTestPlatform) UsePlatformAutoDetectInterfaceControl() bool            { return false }
func (*runtimeTestPlatform) UnderNetworkExtension() bool                            { return false }
func (*runtimeTestPlatform) ClearDNSCache()                                         {}
func (*runtimeTestPlatform) UsePlatformConnectionOwnerFinder() bool                 { return true }
func (*runtimeTestPlatform) UsePlatformWIFIMonitor() bool                           { return true }
func (*runtimeTestPlatform) UsePlatformNeighborResolver() bool                      { return false }
func (*runtimeTestPlatform) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrNotExist
}

type runtimeTestBarrier struct {
	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once
}

func newRuntimeTestBarrier() *runtimeTestBarrier {
	return &runtimeTestBarrier{entered: make(chan struct{}), release: make(chan struct{})}
}
func (b *runtimeTestBarrier) block() { b.enterOnce.Do(func() { close(b.entered) }); <-b.release }
func (b *runtimeTestBarrier) open()  { b.releaseOnce.Do(func() { close(b.release) }) }

// Time limits only diagnose missing progress. Every race is ordered by an
// explicit constructor, lifecycle, publication or cleanup barrier, never sleep.
func runtimeTestWait(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", description)
	}
}

func runtimeTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

type runtimeTestSocks struct {
	*socks.Outbound
	ctx           context.Context
	access        sync.Mutex
	stages        []adapter.StartStage
	closed        chan struct{}
	closeCount    int
	startHook     func(adapter.StartStage) error
	closeHook     func() error
	idleHook      func(bool)
	closeIdleHook func()
	dialHook      func(context.Context, string, M.Socksaddr) (net.Conn, error)
}

func (o *runtimeTestSocks) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if o.dialHook != nil {
		return o.dialHook(ctx, network, destination)
	}
	return o.Outbound.DialContext(ctx, network, destination)
}

func (o *runtimeTestSocks) SetKeepIdleConnections(keep bool) {
	o.access.Lock()
	hook := o.idleHook
	o.access.Unlock()
	if hook != nil {
		hook(keep)
	}
}

func (o *runtimeTestSocks) CloseIdleConnections() {
	o.access.Lock()
	hook := o.closeIdleHook
	o.access.Unlock()
	if hook != nil {
		hook()
	}
}

func (o *runtimeTestSocks) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	o.access.Lock()
	o.stages = append(o.stages, stage)
	hook := o.startHook
	o.access.Unlock()
	if hook != nil {
		return hook(stage)
	}
	return nil
}

func (o *runtimeTestSocks) cleanup() error {
	o.access.Lock()
	o.closeCount++
	hook := o.closeHook
	o.access.Unlock()
	var err error
	if hook != nil {
		err = hook()
	}
	close(o.closed)
	return err
}

func (o *runtimeTestSocks) snapshot() ([]adapter.StartStage, int) {
	o.access.Lock()
	defer o.access.Unlock()
	return append([]adapter.StartStage(nil), o.stages...), o.closeCount
}

type runtimeTestFixture struct {
	box             *Box
	ctx             context.Context
	access          sync.Mutex
	objects         map[string][]*runtimeTestSocks
	constructorHook func(*runtimeTestSocks) error
	// content is the configuration the fixture actually started with.
	content []byte
}

func newRuntimeTestConstruction(t *testing.T, content []byte, constructorHook func(*runtimeTestSocks) error) (*runtimeTestFixture, Options) {
	t.Helper()
	if runtime.GOOS == "android" {
		t.Skip("Android system certificate boundary requires its own platform fixture")
	}
	f := &runtimeTestFixture{objects: make(map[string][]*runtimeTestSocks), constructorHook: constructorHook}
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	group.RegisterSelector(outbounds)
	outbound.Register[option.SOCKSOutboundOptions](outbounds, C.TypeSOCKS, func(ctx context.Context, router adapter.Router, log log.ContextLogger, tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
		actual, err := socks.NewOutbound(ctx, router, log, tag, options)
		if err != nil {
			return nil, err
		}
		observed := &runtimeTestSocks{Outbound: actual.(*socks.Outbound), ctx: ctx, closed: make(chan struct{})}
		if err := adapter.DeferConstructionCleanup(ctx, observed.cleanup); err != nil {
			return nil, err
		}
		f.access.Lock()
		f.objects[tag] = append(f.objects[tag], observed)
		hook := f.constructorHook
		f.access.Unlock()
		if hook != nil {
			if err := hook(observed); err != nil {
				return nil, err
			}
		}
		return observed, nil
	})
	dnsTransports := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsTransports)
	transport.RegisterTCP(dnsTransports)
	local.RegisterTransport(dnsTransports)
	ctx := Context(context.Background(), inbound.NewRegistry(), outbounds, endpoint.NewRegistry(), dnsTransports, boxService.NewRegistry(), boxCertificate.NewRegistry())
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, &runtimeTestPlatform{})
	f.ctx = ctx
	var options option.Options
	if err := json.UnmarshalContext(ctx, content, &options); err != nil {
		t.Fatal(err)
	}
	return f, Options{Options: options, Context: ctx}
}

func newRuntimeTestFixture(t *testing.T, content []byte, constructorHook func(*runtimeTestSocks) error) *runtimeTestFixture {
	t.Helper()
	f, options := newRuntimeTestConstruction(t, content, constructorHook)
	instance, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	f.box = instance
	if instance.runtime == nil {
		t.Fatal("Box.New did not use the connected initial construction path")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := instance.closeRuntimeResourcesContext(ctx); err != nil {
			t.Errorf("runtime fixture cleanup: %v", err)
			return
		}
		if err := instance.CloseWithResult(); err != nil {
			t.Errorf("outer fixture cleanup: %v", err)
		}
	})
	return f
}

func runtimeTestConfig(port int, domain string) []byte {
	return []byte(fmt.Sprintf(`{
		"log":{"disabled":true},
		"dns":{"servers":[{"type":"udp","tag":"resolver","server":"192.0.2.53"}],"final":"resolver"},
		"outbounds":[
			{"type":"socks","tag":"a","server":"192.0.2.1","server_port":%d,"version":"5"},
			{"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080,"version":"5"},
			{"type":"selector","tag":"select","outbounds":["a","b"],"default":"a"}
		],
		"route":{"final":"select","rule_set":[{"type":"inline","tag":"sites","rules":[{"domain_suffix":[%q]}]}],"rules":[{"rule_set":"sites","action":"route","outbound":"select"}]}
	}`, port, domain))
}

func (f *runtimeTestFixture) start(t *testing.T) {
	t.Helper()
	f.checkStart(t, f.box.Start())
}

func (f *runtimeTestFixture) checkStart(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		// Diagnostic traversal is best effort; the original Start error remains fatal.
		func() {
			defer func() {
				if panicValue := recover(); panicValue != nil {
					t.Logf("runtime fixture start diagnostics unavailable: panic_type=%T", panicValue)
				}
			}()
			var opErr *net.OpError
			if errors.As(err, &opErr) && opErr != nil {
				t.Logf("runtime fixture start net.OpError: op=%q net=%q source=%v addr=%v cause=%T: %v", opErr.Op, opErr.Net, opErr.Source, opErr.Addr, opErr.Err, opErr.Err)
				cause := opErr.Err
				if syscallErr, ok := errors.AsType[*os.SyscallError](cause); ok {
					if syscallErr == nil {
						return
					}
					t.Logf("runtime fixture start os.SyscallError: syscall=%q cause=%T: %v", syscallErr.Syscall, syscallErr.Err, syscallErr.Err)
					cause = syscallErr.Err
				}
				if errno, ok := errors.AsType[syscall.Errno](cause); ok {
					t.Logf("runtime fixture start syscall.Errno: %d", errno)
				}
			}
		}()
		t.Fatal(err)
	}
}

func (f *runtimeTestFixture) object(t *testing.T, tag string, index int) *runtimeTestSocks {
	t.Helper()
	f.access.Lock()
	defer f.access.Unlock()
	if len(f.objects[tag]) <= index {
		t.Fatalf("missing %s constructor %d", tag, index)
	}
	return f.objects[tag][index]
}

func (f *runtimeTestFixture) count(tag string) int {
	f.access.Lock()
	defer f.access.Unlock()
	return len(f.objects[tag])
}

func (f *runtimeTestFixture) setConstructorHook(hook func(*runtimeTestSocks) error) {
	f.access.Lock()
	f.constructorHook = hook
	f.access.Unlock()
}

func (f *runtimeTestFixture) identity() RuntimeIdentity {
	f.box.runtime.access.Lock()
	defer f.box.runtime.access.Unlock()
	return f.box.runtime.active
}

func (f *runtimeTestFixture) plan(t *testing.T, content []byte) (RuntimeConfigPlan, RuntimeConfigApply) {
	t.Helper()
	plan, err := f.box.planRuntimeConfig(context.Background(), "actor-a", f.identity(), content)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Applicable || len(plan.Errors) != 0 {
		t.Fatalf("candidate not applicable: %+v", plan)
	}
	return plan, RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest}
}

func (f *runtimeTestFixture) acquire(t *testing.T) (adapter.RuntimeLease, *runtimeView) {
	t.Helper()
	lease, err := f.box.runtime.store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Release)
	view, ok := lease.View().(*runtimeView)
	if !ok {
		t.Fatal("published graph does not contain actual runtime view")
	}
	return lease, view
}

func (f *runtimeTestFixture) routeTCPPipe(t *testing.T, ctx context.Context, leaf *runtimeTestSocks) (net.Conn, net.Conn, <-chan struct{}) {
	t.Helper()
	client, clientPeer := net.Pipe()
	remote, remotePeer := net.Pipe()
	t.Cleanup(func() { _ = clientPeer.Close(); _ = remotePeer.Close() })
	dialed := false
	leaf.dialHook = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		dialed = true
		return remote, nil
	}
	closed := make(chan struct{})
	f.box.Router().RouteConnectionEx(ctx, client, adapter.InboundContext{
		Source: M.ParseSocksaddr("192.0.2.10:1234"), Destination: M.ParseSocksaddr("198.51.100.2:80"),
	}, func(error) { close(closed) })
	if !dialed {
		_ = remote.Close()
		t.Fatal("route did not dial the expected leaf")
	}
	return clientPeer, remotePeer, closed
}

func runtimeTestResource(t *testing.T, f *runtimeTestFixture, id adapter.RuntimeResourceID) *runtimeResource {
	t.Helper()
	f.box.runtime.access.Lock()
	defer f.box.runtime.access.Unlock()
	resource := f.box.runtime.catalog[id]
	if resource == nil {
		t.Fatalf("resource not catalogued: %+v", id)
	}
	return resource
}

func runtimeTestApplyAsync(f *runtimeTestFixture, ctx context.Context, request RuntimeConfigApply) <-chan struct {
	operation RuntimeConfigOperation
	err       error
} {
	result := make(chan struct {
		operation RuntimeConfigOperation
		err       error
	}, 1)
	go func() {
		operation, err := f.box.applyRuntimeConfig(ctx, "actor-a", request)
		result <- struct {
			operation RuntimeConfigOperation
			err       error
		}{operation, err}
	}()
	return result
}

func runtimeTestReceiveApply(t *testing.T, result <-chan struct {
	operation RuntimeConfigOperation
	err       error
},
) RuntimeConfigOperation {
	t.Helper()
	select {
	case value := <-result:
		if value.err != nil {
			t.Fatal(value.err)
		}
		return value.operation
	case <-time.After(5 * time.Second):
		t.Fatal("Apply did not return after its barrier opened")
		return RuntimeConfigOperation{}
	}
}

func runtimeTestLoopbackDNS(t *testing.T, hostname string) (int, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	var queries atomic.Int32
	started := make(chan struct{})
	server := &mdns.Server{
		PacketConn:        conn,
		NotifyStartedFunc: func() { close(started) },
		Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, request *mdns.Msg) {
			reply := new(mdns.Msg).SetReply(request)
			if len(request.Question) == 1 {
				q := request.Question[0]
				if strings.EqualFold(q.Name, hostname+".") && q.Qtype == mdns.TypeA {
					queries.Add(1)
					reply.Answer = []mdns.RR{&mdns.A{
						Hdr: mdns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: q.Qclass, Ttl: 60},
						A:   net.IPv4(127, 0, 0, 1),
					}}
				}
			}
			_ = w.WriteMsg(reply)
		}),
	}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	t.Cleanup(func() {
		require.NoError(t, server.Shutdown())
		require.NoError(t, <-done)
	})
	runtimeTestWait(t, started, "loopback DNS resolver listening")
	return conn.LocalAddr().(*net.UDPAddr).Port, &queries
}

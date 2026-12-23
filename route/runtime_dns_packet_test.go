package route

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

type packetQueryView struct {
	adapter.RuntimeView
	identity adapter.RuntimeRevision
	dns      adapter.DNSRouter
	router   adapter.Router
}

func (v *packetQueryView) Identity() adapter.RuntimeRevision { return v.identity }
func (v *packetQueryView) DNSRouter() adapter.DNSRouter      { return v.dns }
func (v *packetQueryView) Router() adapter.Router            { return v.router }

type packetQueryDNS struct {
	adapter.DNSRouter
	calls    chan func(*mDNS.Msg, error)
	metadata *adapter.InboundContext
}

func (d *packetQueryDNS) ExchangeAsync(ctx context.Context, _ *mDNS.Msg, _ adapter.DNSQueryOptions, cb func(*mDNS.Msg, error)) {
	d.metadata = adapter.ContextFrom(ctx)
	d.calls <- cb
}

type packetQueryWriter struct {
	N.PacketWriter
	entered chan struct{}
	release chan struct{}
}

func (w *packetQueryWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	close(w.entered)
	<-w.release
	return nil
}

func packetQueryWait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("packet query completion watchdog")
	}
}

func packetQueryPending(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
		t.Fatal("query resource retired before response write completed")
	default:
	}
}

type liveProcessFixture struct{ runtimeProcessFixture }

func (*liveProcessFixture) RecheckSocketOwner(bool) bool { return true }

func TestRuntimeDNSPacketUsesCurrentPolicyAndRetainsOldWriterThroughWrite(t *testing.T) {
	store, err := runtimegraph.NewStore("packet-test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Seal()
	oldDNS := &packetQueryDNS{calls: make(chan func(*mDNS.Msg, error), 1)}
	newDNS := &packetQueryDNS{calls: make(chan func(*mDNS.Msg, error), 1)}
	oldID := adapter.RuntimeRevision{Incarnation: "packet-test", Revision: 1}
	finder := &liveProcessFixture{}
	leaf := &Router{dns: oldDNS, logger: log.NewNOPFactory().Logger(), processSearcher: finder, staticFindProcessLevel: process.FindLevelPath}
	oldGraph, err := runtimegraph.NewGraph(&packetQueryView{identity: oldID, dns: oldDNS, router: leaf}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(adapter.RuntimeRevision{Incarnation: "packet-test"}, oldGraph); err != nil {
		t.Fatal(err)
	}
	oldLease, err := store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer oldLease.Release()
	current := NewRouter(context.Background(), log.NewNOPFactory(), option.RouteOptions{FindProcess: true}, option.DNSOptions{})
	scope := adapter.NewScope(context.Background(), current.logger)
	defer scope.Close()
	if err := current.initializeProcessSearcher(scope, func(process.Config) (process.Searcher, error) { return finder, nil }); err != nil {
		t.Fatal(err)
	}
	newGraph, err := runtimegraph.NewGraph(&packetQueryView{identity: adapter.RuntimeRevision{Incarnation: "packet-test", Revision: 2}, dns: newDNS, router: current}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := adapter.ContextWithRuntimeLease(context.Background(), oldLease)
	ctx = adapter.ContextWithRuntimeDNSIngress(ctx, NewRuntimeDNSRouter(store))
	message := new(mDNS.Msg)
	message.SetQuestion("example.org.", mDNS.TypeA)
	payload, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	writer := &packetQueryWriter{entered: make(chan struct{}), release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(writer.release) })
	done := make(chan struct{})
	started := false
	t.Cleanup(func() {
		unblock()
		if started {
			packetQueryWait(t, done)
		}
	})
	metadata := adapter.InboundContext{
		Network: N.NetworkUDP, Source: M.ParseSocksaddr("127.0.0.1:1234"),
		RouteOriginalDestination: M.ParseSocksaddr("192.0.2.53:53"),
		Destination:              M.ParseSocksaddr("192.0.2.53:5353"),
	}
	// A traffic-only path condition must not make a hijacked query scan the socket again.
	for _, queryCtx := range []context.Context{context.Background(), ctx} {
		leaf.HijackDNSPacket(queryCtx, payload, writer, metadata)
		select {
		case finish := <-oldDNS.calls:
			finish(nil, context.Canceled)
			if finder.lookup.Level != process.FindLevelNone {
				t.Fatal("unexpected lookup for a traffic-only condition", finder.lookup)
			}
		default:
			t.Fatal("missing original DNS query")
		}
	}
	// TUN admits this datagram before publication, then delivers the bare
	// verdict on a background context. DNS must still use the new graph.
	leaf.ctx = adapter.ContextWithFakeIPProtection(context.Background(), mappingTestProtection{})
	rule, err := R.NewRule(leaf.ctx, leaf.logger, option.Rule{DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{Inbound: []string{"tun-in"}},
		RuleAction:     option.RuleAction{Action: C.RuleActionTypeHijackDNS},
	}}, true)
	if err != nil {
		t.Fatal(err)
	}
	leaf.rules = []adapter.Rule{rule}
	ingress := NewRuntimeRouter(store, RuntimeRouterStructure{})
	packet := metadata
	packet.Inbound, packet.InboundType, packet.Domain = "tun-in", C.TypeTun, "example.org"
	verdict := ingress.PreMatch(packet, payload)
	if verdict.Action != adapter.PreMatchHijackDNS || finder.lookup.Level != leaf.findProcessLevel(false) {
		t.Fatal("missing TUN pre-match lookup", verdict.Action, finder.lookup)
	}
	ownership := adapter.RuntimeFlowOwnership(verdict.Ownership)
	packetCtx := ownership.BindContext(context.Background())
	if _, err := store.Publish(oldID, newGraph); err != nil {
		t.Fatal(err)
	}
	if current.NeedFindProcess() {
		for _, want := range []adapter.ProcessLookupLevel{adapter.ProcessLookupNone, adapter.ProcessLookupPath} {
			finder.lookup = processCacheKey{}
			ingress.HijackDNSPacket(packetCtx, payload, writer, packet)
			select {
			case finish := <-newDNS.calls:
				finish(nil, context.Canceled)
				if finder.lookup.Level != want || newDNS.metadata.ProcessLookupLevel != adapter.ProcessLookupPath || newDNS.metadata.ProcessInfo == nil {
					t.Errorf("TUN DNS lookup = %v, want %v with a path-level result", finder.lookup.Level, want)
				}
			default:
				t.Fatal("TUN verdict missed current DNS policy")
			}
		}
	}
	ownership.Release()
	owner, err := current.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), metadata.RouteOriginalDestination.AddrPort(), adapter.ProcessLookupOwner)
	if err != nil || len(owner.ProcessPaths) > 0 {
		t.Fatal("expected owner-level data for the old carrier", owner, err)
	}
	if current.NeedFindProcess() {
		// The carrier's path is already known, but the socket changed hands.
		md := metadata
		md.ProcessInfo, err = current.findProcessInfoCached(ctx, md.Network, md.Source.AddrPort(), md.RouteOriginalDestination.AddrPort(), adapter.ProcessLookupPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, level := range []adapter.ProcessLookupLevel{adapter.ProcessLookupPath, adapter.ProcessLookupNone} {
			md.ProcessLookupLevel = level
			current.HijackDNSPacket(ctx, payload, writer, md)
			select {
			case finish := <-newDNS.calls:
				finish(nil, context.Canceled)
				if newDNS.metadata.ProcessInfo == nil || (newDNS.metadata.ProcessInfo == md.ProcessInfo) != (level == adapter.ProcessLookupNone) {
					t.Fatal("stale socket lookup or replaced inbound owner", level)
				}
			default:
				t.Fatal("missing DNS query")
			}
		}
	}
	metadata.ProcessInfo = owner
	metadata.ProcessLookupLevel = adapter.ProcessLookupOwner
	finder.lookup = processCacheKey{}
	leaf.HijackDNSPacket(ctx, payload, writer, metadata)
	var callback func(*mDNS.Msg, error)
	select {
	case callback = <-newDNS.calls:
		want := processCacheKey{Network: N.NetworkUDP, Source: metadata.Source.AddrPort(), Destination: metadata.RouteOriginalDestination.AddrPort(), Level: adapter.ProcessLookupPath}
		if current.NeedFindProcess() && (newDNS.metadata.ProcessLookupLevel != want.Level ||
			newDNS.metadata.ProcessInfo == nil || len(newDNS.metadata.ProcessInfo.ProcessPaths) == 0 || finder.lookup != want) {
			t.Errorf("current DNS policy path lookup = %v, want %v", finder.lookup, want)
		}
	default:
		t.Fatal("query did not admit current DNS")
	}
	select {
	case <-oldDNS.calls:
		t.Fatal("query used carrier's old DNS policy")
	default:
	}
	oldLease.Release()
	store.Seal()
	packetQueryPending(t, oldGraph.Drained())
	packetQueryPending(t, newGraph.Drained())
	started = true
	go func() {
		defer close(done)
		response := new(mDNS.Msg)
		response.SetReply(message)
		callback(response, nil)
	}()
	packetQueryWait(t, writer.entered)
	packetQueryPending(t, oldGraph.Drained())
	packetQueryPending(t, newGraph.Drained())
	unblock()
	packetQueryWait(t, done)
	packetQueryWait(t, oldGraph.Drained())
	packetQueryWait(t, newGraph.Drained())
}

// A dialer query carrying a routing continuation stays on that view's leaf;
// a query without one admits current.
func TestRuntimeDialDNSFollowsContinuationOrCurrent(t *testing.T) {
	store, err := runtimegraph.NewStore("dial-test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Seal()
	oldDNS := &packetQueryDNS{calls: make(chan func(*mDNS.Msg, error), 1)}
	newDNS := &packetQueryDNS{calls: make(chan func(*mDNS.Msg, error), 1)}
	oldID := adapter.RuntimeRevision{Incarnation: "dial-test", Revision: 1}
	oldGraph, err := runtimegraph.NewGraph(&packetQueryView{identity: oldID, dns: oldDNS}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(adapter.RuntimeRevision{Incarnation: "dial-test"}, oldGraph); err != nil {
		t.Fatal(err)
	}
	oldLease, err := store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer oldLease.Release()
	newGraph, err := runtimegraph.NewGraph(&packetQueryView{identity: adapter.RuntimeRevision{Incarnation: "dial-test", Revision: 2}, dns: newDNS}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Publish(oldID, newGraph); err != nil {
		t.Fatal(err)
	}
	gateway := NewRuntimeDialDNSRouter(store, nil, nil)
	message := new(mDNS.Msg)
	message.SetQuestion("example.org.", mDNS.TypeA)
	for _, row := range []struct {
		ctx  context.Context
		want *packetQueryDNS
	}{{adapter.ContextWithRuntimeLease(context.Background(), oldLease), oldDNS}, {context.Background(), newDNS}} {
		gateway.ExchangeAsync(row.ctx, message, adapter.DNSQueryOptions{}, func(*mDNS.Msg, error) {})
		select {
		case callback := <-row.want.calls:
			callback(nil, nil)
		default:
			t.Fatal("dial query used the wrong DNS leaf")
		}
	}
}

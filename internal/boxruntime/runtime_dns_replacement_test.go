package boxruntime

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	mdns "github.com/miekg/dns"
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
	// Adding or removing a set, or an IP predicate used by DNS, still binds the router.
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
	current := router(config(1081, "old.test", sites("new.test")))
	if slices.Contains(current.node.Dependencies, "rule-set:sites") {
		t.Fatal("pure-domain set remained a DNS router dependency")
	}
	withIP := config(1081, "old.test", sites("new.test")+`,{"ip_cidr":["192.0.2.0/24"]}`)
	if !slices.Contains(router(withIP).node.Dependencies, "rule-set:sites") {
		t.Fatal("IP predicate did not bind the set to the DNS router")
	}
	routeOnly := strings.Replace(string(withIP), `{"rule_set":"sites"}`, `{"domain":"dns-only.test"}`, 1)
	if slices.Contains(router([]byte(routeOnly)).node.Dependencies, "rule-set:sites") {
		t.Fatal("route-only IP rule set bound the DNS router")
	}
	removed := strings.Replace(string(config(1081, "old.test", sites("new.test"))), `{"type":"inline","tag":"sites","rules":[{"domain_suffix":["new.test"]}]}`, `{"type":"inline","tag":"other","rules":[{"domain_suffix":["new.test"]}]}`, 1)
	if router([]byte(removed)).node.Fingerprint == current.node.Fingerprint {
		t.Fatal("removing a late-bound set kept the DNS router fingerprint")
	}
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
// dialer, and removing a policy it uses still fails without publishing.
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
	expected := f.identity()
	_, removal := f.plan(t, config(other))
	operation := runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, context.Background(), removal))
	if !strings.HasSuffix(operation.State, "UNAPPLIED") || f.identity() != expected {
		t.Fatal("removing a used resolver policy published", operation)
	}
}

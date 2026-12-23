package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"

	"github.com/florianl/go-nfqueue/v2"
	"github.com/sagernet/netlink"
	"github.com/sagernet/nftables"
	"golang.org/x/sys/unix"
)

func TestRedirectReclassificationNeedsNeighborRead(t *testing.T) {
	previous := &Options{IncludeInterface: []string{"lan0"}}
	routeOnly := *previous
	routeOnly.StrictRoute = true
	routeOnly.Inet4RouteExcludeAddress = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	r := &autoRedirect{tunOptions: &routeOnly}
	if changed, needed := r.neighborReclassification(previous); changed || needed {
		t.Fatal("prefix exclusion or strict routing scheduled a neighbor scan")
	}
	r.joinedAddresses = map[string]reclassifiedNeighbor{"old": {}}
	if changed, needed := r.neighborReclassification(previous); changed || !needed {
		t.Fatal("remembered reclassification must check whether its IP moved")
	}
	r.joinedAddresses = nil
	if changed, needed := r.neighborReclassification(nil); !changed || !needed {
		t.Fatal("enabling auto-redirect must check existing flows")
	}
	routeOnly.IncludeInterface = []string{"lan1"}
	if changed, needed := r.neighborReclassification(previous); !changed || !needed {
		t.Fatal("changing the included interface must check existing flows")
	}
	routeOnly.IncludeInterface = previous.IncludeInterface
	routeOnly.ExcludeMACAddress = []net.HardwareAddr{{2, 0, 0, 0, 0, 1}}
	if changed, needed := r.neighborReclassification(previous); !changed || !needed {
		t.Fatal("changing the excluded MAC must check existing flows")
	}
}

func TestRedirectReclassifiedNeighbors(t *testing.T) {
	a, b, c := net.HardwareAddr{2, 0, 0, 0, 0, 0x0a}, net.HardwareAddr{2, 0, 0, 0, 0, 0x0b}, net.HardwareAddr{2, 0, 0, 0, 0, 0x0c}
	neighbors := []netlink.Neigh{
		{LinkIndex: 3, IP: net.ParseIP("10.10.0.10"), HardwareAddr: a},
		{LinkIndex: 3, IP: net.ParseIP("fe80::a"), HardwareAddr: a},
		{LinkIndex: 3, IP: net.ParseIP("10.10.0.11"), HardwareAddr: b},
		{LinkIndex: 4, IP: net.ParseIP("10.10.0.12"), HardwareAddr: c},
		{LinkIndex: 3, IP: net.ParseIP("10.10.0.13")}, // no link-layer address
	}
	links := map[int]string{3: "lan0", 4: "lan1"}
	include := func(macs ...net.HardwareAddr) *Options { return &Options{IncludeMACAddress: macs} }
	exclude := func(macs ...net.HardwareAddr) *Options { return &Options{ExcludeMACAddress: macs} }
	// The forwarding-off form captures only local ingress.
	local := func(options *Options) *Options { options.IncludeInterface = []string{"lo"}; return options }
	for _, test := range []struct {
		name                string
		previous, next      *Options
		wantJoins, wantLeft string
	}{
		{"include", include(a), include(b), "[10.10.0.11]", "[10.10.0.10 fe80::a]"},
		{"include more", include(a), include(a, c), "[10.10.0.12]", "[]"},
		{"exclude", exclude(a), exclude(a, b), "[]", "[10.10.0.11]"},
		{"include to exclude", include(b), exclude(a), "[10.10.0.12]", "[]"},
		{"exclude to include", exclude(a), include(a), "[10.10.0.10 fe80::a]", "[10.10.0.11 10.10.0.12]"},
		{"degraded to include", nil, include(a), "[10.10.0.10 fe80::a]", "[]"},
		{"degraded to all", nil, &Options{}, "[10.10.0.10 fe80::a 10.10.0.11 10.10.0.12]", "[]"},
		{"unchanged", include(a), include(a), "[]", "[]"},
		{"unchanged exclude", exclude(b), exclude(b), "[]", "[]"},
		{"include to local ingress", include(a), local(include(a)), "[]", "[10.10.0.10 fe80::a]"},
		{"local ingress to include", local(include(a)), include(a), "[10.10.0.10 fe80::a]", "[]"},
		{"exclude to local ingress", exclude(a), local(exclude(a)), "[]", "[10.10.0.11 10.10.0.12]"},
		{"exclude an interface", exclude(a), &Options{ExcludeMACAddress: []net.HardwareAddr{a}, ExcludeInterface: []string{"lan1"}}, "[]", "[10.10.0.12]"},
	} {
		joined, left := reclassifiedNeighbors(neighbors, links, test.previous, test.next)
		addresses := func(neighbors []netlink.Neigh) string {
			return fmt.Sprint(common.Map(neighbors, func(it netlink.Neigh) net.IP { return it.IP }))
		}
		if got := addresses(joined); got != test.wantJoins {
			t.Errorf("%s: joined %s, want %s", test.name, got, test.wantJoins)
		}
		if got := addresses(left); got != test.wantLeft {
			t.Errorf("%s: left %s, want %s", test.name, got, test.wantLeft)
		}
	}
}

func TestRedirectReclassifiedUDPWithoutNeighbor(t *testing.T) {
	queue := &nfqueueHandler{
		udpSources: common.Must1(freelru.New[netip.Addr, queuedUDPSource](16, maphash.NewHasher[netip.Addr]().Hash32, false)),
	}
	mac := []byte{2, 0, 0, 0, 0, 0x0a}
	other := []byte{2, 0, 0, 0, 0, 0x0b}
	lan, otherLink := uint32(3), uint32(4)
	prerouting, localOut := uint8(unix.NF_INET_PRE_ROUTING), uint8(unix.NF_INET_LOCAL_OUT)
	ingress := nfqueue.Attribute{Hook: &prerouting, InDev: &lan, HwAddr: &mac}
	observe := func(source string, attr nfqueue.Attribute, protocol uint8, action FlowAction) {
		queue.rememberUDPSource(attr, preMatchPacket{
			protocol: protocol,
			source:   netip.AddrPortFrom(netip.MustParseAddr(source), 45000),
		}, action)
	}
	for _, source := range []string{"10.10.0.10", "2001:db8:1::10", "10.10.0.11", "10.10.0.12", "10.10.0.15", "10.10.0.16", "10.10.0.1", "203.0.113.10"} {
		observe(source, ingress, unix.IPPROTO_UDP, ActionFlow)
	}
	observe("10.10.0.12", nfqueue.Attribute{Hook: &prerouting, InDev: &lan, HwAddr: &other}, unix.IPPROTO_UDP, ActionFlow)
	observe("10.10.0.15", nfqueue.Attribute{Hook: &prerouting, InDev: &otherLink, HwAddr: &mac}, unix.IPPROTO_UDP, ActionFlow)
	observe("10.10.0.13", nfqueue.Attribute{Hook: &localOut, InDev: &lan, HwAddr: &mac}, unix.IPPROTO_UDP, ActionFlow)
	observe("10.10.0.14", ingress, unix.IPPROTO_UDP, ActionBypass)
	observe("10.10.0.17", ingress, unix.IPPROTO_TCP, ActionFlow)
	observe("10.10.0.18", nfqueue.Attribute{Hook: &prerouting, InDev: &lan}, unix.IPPROTO_UDP, ActionFlow)
	observe("10.10.0.19", nfqueue.Attribute{Hook: &prerouting, InDev: &lan, HwAddr: &other}, unix.IPPROTO_UDP, ActionFlow)
	expired := netip.MustParseAddr("10.10.0.16")
	source, _ := queue.udpSources.Peek(expired)
	queue.udpSources.AddWithLifetime(expired, source, -time.Second)

	neighbors := []netlink.Neigh{{LinkIndex: int(lan), HardwareAddr: other, IP: net.ParseIP("10.10.0.11")}}
	links := map[int]string{int(lan): "lan0", int(otherLink): "lan1"}
	addresses := []netlink.Addr{
		{LinkIndex: int(lan), IPNet: common.Must1(netlink.ParseIPNet("10.10.0.1/24"))},
		{LinkIndex: int(lan), IPNet: common.Must1(netlink.ParseIPNet("2001:db8:1::1/64"))},
	}
	next := &Options{ExcludeMACAddress: []net.HardwareAddr{mac}}
	clients, _ := queue.reclassifiedUDPSources(neighbors, links, addresses, &Options{}, next)
	if len(clients) != 2 || !clients[netip.MustParseAddr("10.10.0.10")] || !clients[netip.MustParseAddr("2001:db8:1::10")] {
		t.Fatalf("only the two unlearned on-link sources should reset: %v", clients)
	}
	filter := reclassifiedFlows{
		departingUDP: clients, local: []net.IP{addresses[0].IP},
		mask: 0x2027, inputMark: 0x2023,
	}
	for _, tc := range []struct {
		src, dst string
		protocol uint8
		mark     uint32
		want     bool
	}{
		{"10.10.0.10", "203.0.113.10", unix.IPPROTO_UDP, 0x802023, true},
		{"2001:db8:1::10", "2001:db8:2::10", unix.IPPROTO_UDP, 0x2023, true},
		{"10.10.0.10", "203.0.113.10", unix.IPPROTO_UDP, 0x2024, false},
		{"10.10.0.10", "203.0.113.10", unix.IPPROTO_TCP, 0x2023, false},
		{"203.0.113.10", "10.10.0.10", unix.IPPROTO_UDP, 0x2023, false},
		{"10.10.0.10", "10.10.0.1", unix.IPPROTO_UDP, 0x2023, false},
		{"10.10.0.11", "203.0.113.10", unix.IPPROTO_UDP, 0x2023, false},
	} {
		flow := &netlink.ConntrackFlow{Mark: tc.mark}
		flow.Forward.SrcIP, flow.Forward.DstIP = net.ParseIP(tc.src), net.ParseIP(tc.dst)
		flow.Forward.Protocol = tc.protocol
		if got := filter.MatchConntrackFlow(flow); got != tc.want {
			t.Errorf("%+v: matched %v", tc, got)
		}
	}
	clients, joining := queue.reclassifiedUDPSources(neighbors, links, addresses, next, &Options{})
	if len(clients) != 0 || len(joining) != 2 {
		t.Fatalf("returning sources: left %v, joined %v", clients, joining)
	}
	filter.departingUDP, filter.outputMark = clients, 0x2024
	bypass := &netlink.ConntrackFlow{Mark: 0x802024}
	bypass.Forward.Protocol = unix.IPPROTO_UDP
	bypass.Forward.SrcIP, bypass.Forward.SrcPort = net.ParseIP("10.10.0.10"), 45000
	bypass.Forward.DstIP, bypass.Forward.DstPort = net.ParseIP("203.0.113.10"), 443
	local, tcp, proxy, later := *bypass, *bypass, *bypass, *bypass
	local.Forward.DstIP, tcp.Forward.Protocol, proxy.Mark = addresses[0].IP, unix.IPPROTO_TCP, 0x2023
	later.Forward.SrcPort++
	records := filter.joiningUDPReplies([]*netlink.ConntrackFlow{bypass, &local, &tcp, &proxy}, joining, links)
	r := &autoRedirect{tunOptions: &Options{}, joinedAddresses: records}
	elements := r.nftablesReclassifiedElements(nftables.TableFamilyIPv4)
	if len(elements[0]) != 0 || len(elements[1]) != 1 || len(elements[2]) != 0 || !filter.MatchConntrackFlow(bypass) {
		t.Fatalf("wanted only the direct UDP reply tuple: %v", elements)
	}
	for _, flow := range []*netlink.ConntrackFlow{&local, &tcp, &proxy, &later} {
		if filter.MatchConntrackFlow(flow) {
			t.Errorf("unexpected deletion: %v", flow)
		}
	}
}

func TestRedirectReclassifiedFlows(t *testing.T) {
	// 10.10.0.10 is a reclassified device; 10.10.0.1 is local.
	filter := reclassifiedFlows{joined: []net.IP{net.ParseIP("10.10.0.10")}, local: []net.IP{net.ParseIP("10.10.0.1")}}
	for _, test := range []struct {
		source, destination string
		want                bool
	}{
		{"10.10.0.10", "203.0.113.10", true},  // from the device
		{"203.0.113.10", "10.10.0.10", true},  // resumed by its server
		{"10.10.0.11", "203.0.113.10", false}, // unchanged device
		{"10.10.0.1", "10.10.0.10", false},    // local flow to the device
	} {
		flow := &netlink.ConntrackFlow{}
		flow.Forward.SrcIP, flow.Forward.DstIP = net.ParseIP(test.source), net.ParseIP(test.destination)
		if got := filter.MatchConntrackFlow(flow); got != test.want {
			t.Errorf("%s->%s: matched %v, want %v", test.source, test.destination, got, test.want)
		}
	}
	// A new client flow may already use the replacement rules by the
	// time conntrack is dumped for deletion.
	filter.mask, filter.inputMark, filter.outputMark = 0x2027, 0x2023, 0x2024
	filter.left = []net.IP{net.ParseIP("2001:db8::10"), net.ParseIP("10.20.0.10")}
	filter.markMode = true
	for _, test := range []struct {
		src, dst     string
		old, current uint32
	}{
		{"10.10.0.10", "203.0.113.10", 0x802024, 0x802023},
		{"10.10.0.10", "10.20.0.10", 0x802024, 0x802023}, // both clients changed
		{"2001:db8::10", "2001:db8:2::11", 0x802023, 0x802024},
	} {
		flow := &netlink.ConntrackFlow{Mark: test.old}
		flow.Forward.Protocol, flow.Forward.SrcIP, flow.Forward.DstIP = unix.IPPROTO_UDP, net.ParseIP(test.src), net.ParseIP(test.dst)
		if !filter.MatchConntrackFlow(flow) {
			t.Errorf("%s: missed old mark %#x", test.src, flow.Mark)
		}
		flow.Mark = test.current
		if filter.MatchConntrackFlow(flow) {
			t.Errorf("%s: deleted current mark %#x", test.src, flow.Mark)
		}
	}
}

func TestRedirectJoinedFlowKeys(t *testing.T) {
	// 10.10.0.10 and fe80::a join; 10.10.0.11 keeps its verdict.
	joined := []net.IP{net.IPv4(10, 10, 0, 10).To4(), net.ParseIP("fe80::a")}
	var flows []*netlink.ConntrackFlow
	for _, it := range []struct {
		protocol            uint8
		source, destination string
		sourcePort, dstPort uint16
	}{
		{unix.IPPROTO_UDP, "10.10.0.10", "203.0.113.10", 40000, 7001}, // from the device
		{unix.IPPROTO_UDP, "203.0.113.10", "10.10.0.10", 7002, 40001}, // resumed by its server
		{unix.IPPROTO_UDP, "fe80::a", "2001:db8::10", 40002, 53},
		{unix.IPPROTO_UDP, "10.10.0.11", "203.0.113.10", 40003, 7001}, // unchanged device
		{unix.IPPROTO_TCP, "10.10.0.10", "203.0.113.10", 40004, 7001}, // the joined address set resets TCP
		{unix.IPPROTO_ICMP, "10.10.0.10", "203.0.113.10", 0, 0},
	} {
		flow := &netlink.ConntrackFlow{}
		flow.Forward.Protocol, flow.Forward.SrcIP, flow.Forward.DstIP = it.protocol, net.ParseIP(it.source), net.ParseIP(it.destination)
		flow.Forward.SrcPort, flow.Forward.DstPort = it.sourcePort, it.dstPort
		flows = append(flows, flow)
	}
	keys4, keys6 := joinedFlowKeys(flows, joined[0]), joinedFlowKeys(flows, joined[1])
	// server address . server port . device address . device port
	want4 := "[" +
		"[203 0 113 10 27 89 0 0 10 10 0 10 156 64 0 0] " +
		"[203 0 113 10 27 90 0 0 10 10 0 10 156 65 0 0]]"
	want6 := "[[32 1 13 184 0 0 0 0 0 0 0 0 0 0 0 16 0 53 0 0 254 128 0 0 0 0 0 0 0 0 0 0 0 0 0 10 156 66 0 0]]"
	if got := fmt.Sprint(keys4); got != want4 {
		t.Errorf("IPv4 keys %s, want %s", got, want4)
	}
	if got := fmt.Sprint(keys6); got != want6 {
		t.Errorf("IPv6 keys %s, want %s", got, want6)
	}
}

func TestRedirectForwardedSources(t *testing.T) {
	// 10.10.0.1 and 192.0.2.1 are local; 192.0.2.2 is the gateway, 192.0.2.3
	// a DNS server next to it.
	local := []net.IP{net.ParseIP("10.10.0.1"), net.ParseIP("192.0.2.1")}
	var flows []*netlink.ConntrackFlow
	for _, it := range [][2]string{
		{"10.10.0.10", "203.0.113.10"}, // a device
		{"fe80::a", "2001:db8::10"},    // a device over IPv6
		{"10.10.0.11", "192.0.2.3"},    // a device querying the server
		{"10.10.0.12", "10.10.0.1"},    // a device to the host
		{"192.0.2.2", "192.0.2.1"},     // the gateway to the host
		{"192.0.2.1", "192.0.2.3"},     // the host to the server
	} {
		flow := &netlink.ConntrackFlow{}
		flow.Forward.SrcIP, flow.Forward.DstIP = net.ParseIP(it[0]), net.ParseIP(it[1])
		flows = append(flows, flow)
	}
	sources := forwardedSources(flows, local)
	for _, test := range []struct {
		address net.IP
		want    bool
	}{
		{net.IPv4(10, 10, 0, 10).To4(), true}, // neighbors list IPv4 in 4 bytes
		{net.ParseIP("fe80::a"), true},
		{net.ParseIP("10.10.0.11"), true},
		{net.ParseIP("10.10.0.12"), false},
		{net.ParseIP("192.0.2.2"), false},
		{net.ParseIP("192.0.2.3"), false},
		{net.ParseIP("224.0.0.22"), false},
		{net.ParseIP("ff02::16"), false},
	} {
		if got := sources[string(test.address.To16())]; got != test.want {
			t.Errorf("%s: source %v, want %v", test.address, got, test.want)
		}
	}
}

// A joined neighbor the options include by MAC is a client without a
// forwarded flow; one they do not name, or a left one, needs a flow.
func TestRedirectReclassifiedClients(t *testing.T) {
	a, b, c := net.HardwareAddr{2, 0, 0, 0, 0, 0x0a}, net.HardwareAddr{2, 0, 0, 0, 0, 0x0b}, net.HardwareAddr{2, 0, 0, 0, 0, 0x0c}
	named := netlink.Neigh{IP: net.ParseIP("10.10.0.10"), HardwareAddr: a}
	unnamed := netlink.Neigh{IP: net.ParseIP("10.10.0.11"), HardwareAddr: b}
	left := netlink.Neigh{IP: net.ParseIP("10.10.0.12"), HardwareAddr: c}
	forwarding := netlink.Neigh{IP: net.ParseIP("10.10.0.13"), HardwareAddr: c}
	flow := &netlink.ConntrackFlow{}
	flow.Forward.SrcIP, flow.Forward.DstIP = forwarding.IP, net.ParseIP("203.0.113.10")
	addresses := func(neighbors []netlink.Neigh) string {
		return fmt.Sprint(common.Map(neighbors, func(it netlink.Neigh) net.IP { return it.IP }))
	}
	for _, test := range []struct {
		name                string
		options             *Options
		wantJoins, wantLeft string
	}{
		{"include", &Options{IncludeMACAddress: []net.HardwareAddr{a, c}}, "[10.10.0.10 10.10.0.13]", "[10.10.0.13]"},
		{"exclude", &Options{ExcludeMACAddress: []net.HardwareAddr{b}}, "[10.10.0.13]", "[10.10.0.13]"},
	} {
		joined, left := reclassifiedClients([]netlink.Neigh{named, unnamed, forwarding}, []netlink.Neigh{left, forwarding}, []*netlink.ConntrackFlow{flow}, []net.IP{net.ParseIP("10.10.0.1")}, test.options)
		if got := addresses(joined); got != test.wantJoins {
			t.Errorf("%s: joined %s, want %s", test.name, got, test.wantJoins)
		}
		if got := addresses(left); got != test.wantLeft {
			t.Errorf("%s: left %s, want %s", test.name, got, test.wantLeft)
		}
	}
}

func TestRedirectRouteReceiptsDoNotClaimFailedAdd(t *testing.T) {
	r := &autoRedirect{}
	route := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET})
	if err := r.addOwnedRedirectRoute(&route, func(*netlink.Route) error { return unix.EEXIST }); !errors.Is(err, unix.EEXIST) {
		t.Fatal(err)
	}
	deletes := 0
	if err := r.clearOwnedRedirectRoutes(func(*netlink.Route) error { deletes++; return nil }, func(*netlink.Rule) error { deletes++; return nil }); err != nil {
		t.Fatal(err)
	}
	if deletes != 0 {
		t.Fatal("attempted deletion of an unowned object")
	}
}

func TestRedirectRouteCleanupRetainsIndependentFailures(t *testing.T) {
	r := &autoRedirect{}
	a := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET})
	b := newRedirectRoute(1001, redirectRouteKey{linkIndex: 8, family: unix.AF_INET6})
	for _, v := range []netlink.Route{a, b} {
		if err := r.addOwnedRedirectRoute(&v, func(*netlink.Route) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	rule := netlink.NewRule()
	rule.Priority = 1
	rule.Table = 1001
	r.redirectOwnedRules.rules = []*netlink.Rule{rule}
	denyRoute, denyRule := errors.New("route denied"), errors.New("rule denied")
	count := 0
	err := r.clearOwnedRedirectRoutes(func(route *netlink.Route) error {
		count++
		if route.LinkIndex == 7 {
			return denyRoute
		}
		return nil
	}, func(*netlink.Rule) error { return denyRule })
	if !errors.Is(err, denyRoute) || !errors.Is(err, denyRule) || count != 2 {
		t.Fatalf("not all cleanup attempted: %v %d", err, count)
	}
	if len(r.redirectOwnedRoutes.routes) != 1 || r.redirectOwnedRoutes.routes[0].LinkIndex != 7 || len(r.redirectOwnedRules.rules) != 1 {
		t.Fatal("cleanup debt not retained precisely")
	}
	count = 0
	err = r.clearOwnedRedirectRoutes(func(route *netlink.Route) error {
		count++
		if route.LinkIndex != 7 {
			t.Fatal("retried successful removal")
		}
		return unix.ESRCH
	}, func(*netlink.Rule) error { return unix.ENOENT })
	if err != nil || count != 1 || len(r.redirectOwnedRoutes.routes) != 0 || len(r.redirectOwnedRules.rules) != 0 {
		t.Fatal("retry did not clear debt", err)
	}
}

func TestRedirectMissingOwnedRouteRestoredWithoutAdoptingForeign(t *testing.T) {
	r := &autoRedirect{redirectRouteTableIndex: 1001, enableIPv4: true}
	owned := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET})
	foreign := newRedirectRoute(1001, redirectRouteKey{linkIndex: 9, family: unix.AF_INET})
	r.redirectOwnedRoutes.routes = []netlink.Route{owned}
	iface := control.Interface{Index: 7, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}
	added := 0
	err := r.reconcileRedirectRoutesWith([]control.Interface{iface}, func() ([]netlink.Route, error) { return []netlink.Route{foreign}, nil }, func(route *netlink.Route) error {
		added++
		if !route.Equal(owned) {
			t.Fatal("unexpected addition")
		}
		return nil
	}, func(*netlink.Route) error { t.Fatal("deleted foreign route"); return nil })
	if err != nil || added != 1 || len(r.redirectOwnedRoutes.routes) != 1 || !r.redirectOwnedRoutes.routes[0].Equal(owned) {
		t.Fatal("missing route not repaired", err)
	}
}

func TestRedirectLiveQueryFailureKeepsDebtAndDoesNotMutate(t *testing.T) {
	r := &autoRedirect{redirectRouteTableIndex: 1001, enableIPv4: true}
	owned := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET})
	r.redirectOwnedRoutes.routes = []netlink.Route{owned}
	denied := errors.New("list failed")
	mutate := func(*netlink.Route) error { t.Fatal("mutated on unknown live state"); return nil }
	err := r.reconcileRedirectRoutesWith(nil, func() ([]netlink.Route, error) { return nil, denied }, mutate, mutate)
	if !errors.Is(err, denied) || len(r.redirectOwnedRoutes.routes) != 1 {
		t.Fatal("unknown became absent", err)
	}
}

func TestRedirectIPv6KernelDefaultsAndDynamicFlagsRetainOwnership(t *testing.T) {
	r := &autoRedirect{redirectRouteTableIndex: 1001, enableIPv6: true}
	owned := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET6})
	if owned.Priority != 1024 {
		t.Fatal("IPv6 metric must be explicit")
	}
	owned.Priority = 0 // receipt predating explicit metric normalization
	live := owned
	live.Priority = 1024
	live.Scope = netlink.SCOPE_UNIVERSE
	live.Flags = unix.RTNH_F_LINKDOWN
	r.redirectOwnedRoutes.routes = []netlink.Route{owned}
	iface := control.Interface{Index: 7, Addresses: []netip.Prefix{netip.MustParsePrefix("2001:db8::1/64")}}
	mutate := func(*netlink.Route) error { t.Fatal("normalized live route treated as absent"); return nil }
	err := r.reconcileRedirectRoutesWith([]control.Interface{iface}, func() ([]netlink.Route, error) { return []netlink.Route{live}, nil }, mutate, mutate)
	if err != nil || len(r.redirectOwnedRoutes.routes) != 1 {
		t.Fatal("lost normalized ownership", err)
	}
}

func TestRedirectUnexplainedLiveSelectorChangePreservesAllDebt(t *testing.T) {
	r := &autoRedirect{redirectRouteTableIndex: 1001, enableIPv6: true}
	owned := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET6})
	other := newRedirectRoute(1001, redirectRouteKey{linkIndex: 8, family: unix.AF_INET6})
	live := owned
	live.Scope = netlink.SCOPE_UNIVERSE
	live.Priority = 999
	r.redirectOwnedRoutes.routes = []netlink.Route{other, owned}
	mutate := func(*netlink.Route) error { t.Fatal("mutated ambiguous ownership"); return nil }
	err := r.reconcileRedirectRoutesWith(nil, func() ([]netlink.Route, error) { return []netlink.Route{live}, nil }, mutate, mutate)
	if err == nil || len(r.redirectOwnedRoutes.routes) != 2 || !r.redirectOwnedRoutes.routes[0].Equal(other) {
		t.Fatal("uncertainty lost cleanup debt", err)
	}
}

func TestRedirectLegacyIPv6RemovalUsesKernelRouteSelectors(t *testing.T) {
	r := &autoRedirect{redirectRouteTableIndex: 1001, enableIPv6: true}
	receipt := newRedirectRoute(1001, redirectRouteKey{linkIndex: 7, family: unix.AF_INET6})
	live := receipt
	live.Scope = netlink.SCOPE_UNIVERSE
	receipt.Priority = 0
	r.redirectOwnedRoutes.routes = []netlink.Route{receipt}
	removed := 0
	err := r.reconcileRedirectRoutesWith(nil, func() ([]netlink.Route, error) { return []netlink.Route{live}, nil }, func(*netlink.Route) error { t.Fatal("unexpected add"); return nil }, func(route *netlink.Route) error {
		removed++
		if route.Priority != 1024 || route.Scope != netlink.SCOPE_UNIVERSE {
			t.Fatal("imprecise IPv6 delete")
		}
		return nil
	})
	if err != nil || removed != 1 || len(r.redirectOwnedRoutes.routes) != 0 {
		t.Fatal("legacy removal not complete", err)
	}
}

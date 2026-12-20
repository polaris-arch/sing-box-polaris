package tun

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/control"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestNetworkUpdateMonitorRouteMessages(t *testing.T) {
	for name, test := range map[string]struct {
		messageType int
		emits       bool
	}{
		"add":    {unix.RTM_ADD, true},
		"delete": {unix.RTM_DELETE, true},
		"change": {unix.RTM_CHANGE, true},
		"miss":   {unix.RTM_MISS, false},
		"get":    {unix.RTM_GET, false},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := (&route.RouteMessage{
				Version: unix.RTM_VERSION,
				Type:    test.messageType,
				Addrs:   []route.Addr{&route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{192, 0, 2, 1}}},
			}).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if isUpdate := isRouteUpdate(data); isUpdate != test.emits {
				t.Fatalf("network update = %v, want %v", isUpdate, test.emits)
			}
		})
	}
}

func TestDefaultRouteInterfaceIndex(t *testing.T) {
	makeRoute := func(index, flags int, destination, mask route.Addr) *route.RouteMessage {
		addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
		addrs[unix.RTAX_DST] = destination
		addrs[unix.RTAX_NETMASK] = mask
		return &route.RouteMessage{Index: index, Flags: flags, Addrs: addrs}
	}
	const active = unix.RTF_UP | unix.RTF_GATEWAY
	messages := []route.Message{
		makeRoute(1, active, &route.Inet6Addr{}, &route.Inet6Addr{IP: [16]byte{255}}),
		makeRoute(2, unix.RTF_GATEWAY, &route.Inet4Addr{}, &route.Inet4Addr{}),
		makeRoute(5, active|unix.RTF_IFSCOPE, &route.Inet6Addr{}, &route.Inet6Addr{}),
		makeRoute(6, active|unix.RTF_IFSCOPE, &route.Inet4Addr{}, &route.Inet4Addr{}),
		makeRoute(3, active, &route.Inet6Addr{}, &route.Inet6Addr{}),
		makeRoute(4, active, &route.Inet4Addr{}, &route.Inet4Addr{}),
	}
	for length, expected := range []int{0, 0, 0, 0, 0, 3, 4} {
		if got := defaultRouteInterfaceIndex(messages[:length]); got != expected {
			t.Fatalf("with %d routes: default interface = %d, want %d", length, got, expected)
		}
	}
}

func TestAddedAddressFamily(t *testing.T) {
	v4 := netip.MustParsePrefix("192.0.2.10/24")
	v6 := netip.MustParsePrefix("2001:db8::1/64")
	other := netip.MustParsePrefix("2001:db8:1::1/64")
	link := netip.MustParsePrefix("fe80::1/64")
	iface := func(index int, addresses ...netip.Prefix) *control.Interface {
		return &control.Interface{Index: index, Name: "en0", Addresses: addresses}
	}
	dual := iface(1, link, v6, v4)
	for name, tc := range map[string]struct {
		before, after *control.Interface
		want          bool
	}{
		"DHCP after IPv6":      {iface(1, link, v6), dual, true},
		"IPv6 after DHCP":      {iface(1, link, v4), dual, true},
		"link local only":      {iface(1, link), dual, false},
		"new network":          {iface(1, link, other), dual, false},
		"same /64, new source": {iface(1, link, netip.MustParsePrefix("2001:db8::2/64")), dual, false},
		"reused name":          {iface(2, link, v6), dual, false},
		"loss":                 {dual, iface(1, link, v6), false},
	} {
		if got := addedAddressFamily(tc.before, tc.after); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

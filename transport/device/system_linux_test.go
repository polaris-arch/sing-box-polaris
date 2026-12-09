//go:build linux

package device

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"testing"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
)

type exclusiveTestNetworkManager struct {
	adapter.NetworkManager
	monitor tun.DefaultInterfaceMonitor
}

func (m exclusiveTestNetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return m.monitor
}

func (exclusiveTestNetworkManager) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}

func (exclusiveTestNetworkManager) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{}
}

func (exclusiveTestNetworkManager) AutoDetectInterface() bool { return false }

func (exclusiveTestNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return nil }

// Run as root inside a throwaway network namespace, e.g.
// SING_BOX_TUN_NETNS_TEST=1 unshare -rn ./device.test -test.run ExclusiveSystemDevice
func TestExclusiveSystemDeviceKeepsForeignTUN(t *testing.T) {
	if os.Getenv("SING_BOX_TUN_NETNS_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("requires SING_BOX_TUN_NETNS_TEST=1 as root in an isolated network namespace")
	}
	const name = "tun-foreign0"
	foreign := &netlink.Tuntap{Name: name, Mode: netlink.TUNTAP_MODE_TUN}
	if err := netlink.LinkAdd(foreign); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(foreign) })
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	address, _ := netlink.ParseAddr("198.51.100.9/28")
	if err = netlink.LinkSetMTU(link, 1495); err != nil {
		t.Fatal(err)
	}
	if err = netlink.AddrAdd(link, address); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		addresses, err := netlink.AddrList(link, netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		var addressText, routeText []string
		for _, address := range addresses {
			addressText = append(addressText, address.IPNet.String())
		}
		for _, route := range routes {
			routeText = append(routeText, fmt.Sprint(route.Dst, route.Table, route.Protocol))
		}
		return fmt.Sprint(link.Attrs().Index, link.Attrs().MTU, link.Attrs().Flags&net.FlagUp, addressText, routeText)
	}
	before := snapshot()
	logger := log.NewNOPFactory().Logger()
	monitor, err := tun.NewDefaultInterfaceMonitor(nil, logger, tun.DefaultInterfaceMonitorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	options := Options{
		Context:         service.ContextWith[adapter.NetworkManager](context.Background(), exclusiveTestNetworkManager{monitor: monitor}),
		Logger:          logger,
		System:          true,
		ExclusiveDevice: true,
		Name:            name,
		MTU:             1500,
		Configuration:   Configuration{MTU: 1500, Address: []netip.Prefix{netip.MustParsePrefix("10.123.41.2/24")}},
	}
	tunnelDevice, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnelDevice.Start(); err == nil {
		t.Fatal("exclusive device attached to a foreign TUN")
	}
	if err = tunnelDevice.Close(); err != nil {
		t.Fatal(err)
	}
	if after := snapshot(); !reflect.DeepEqual(before, after) {
		t.Fatalf("foreign TUN changed:\nbefore %s\nafter  %s", before, after)
	}
	t.Logf("foreign TUN unchanged: %s", before)

	options.Name = "tun-owned0"
	tunnelDevice, err = New(options)
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnelDevice.Start(); err != nil {
		t.Fatalf("exclusive device on a free name: %v", err)
	}
	if _, err = netlink.LinkByName(options.Name); err != nil {
		t.Fatalf("exclusive device not created: %v", err)
	}
	if err = tunnelDevice.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = netlink.LinkByName(options.Name); err == nil {
		t.Fatal("exclusive device left behind after close")
	}
}

// Run as root inside a throwaway network namespace, e.g.
// SING_BOX_TUN_NETNS_TEST=1 unshare -rn ./device.test -test.run SystemDeviceRepliesPassReversePathFilter
func TestSystemDeviceRepliesPassReversePathFilter(t *testing.T) {
	if os.Getenv("SING_BOX_TUN_NETNS_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("requires SING_BOX_TUN_NETNS_TEST=1 as root in an isolated network namespace")
	}
	uplink := &netlink.Dummy{Name: "uplink0"}
	if err := netlink.LinkAdd(uplink); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(uplink) })
	address, _ := netlink.ParseAddr("192.0.2.1/24")
	if err := netlink.AddrAdd(uplink, address); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(uplink); err != nil {
		t.Fatal(err)
	}
	defaultRoute := &netlink.Route{
		Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Gw:        net.ParseIP("192.0.2.254"),
		LinkIndex: uplink.Attrs().Index,
	}
	if err := netlink.RouteAdd(defaultRoute); err != nil {
		t.Fatal(err)
	}
	logger := log.NewNOPFactory().Logger()
	monitor, err := tun.NewDefaultInterfaceMonitor(nil, logger, tun.DefaultInterfaceMonitorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const name = "tun-rpf0"
	tunnelDevice, err := New(Options{
		Context:       service.ContextWith[adapter.NetworkManager](context.Background(), exclusiveTestNetworkManager{monitor: monitor}),
		Logger:        logger,
		System:        true,
		Name:          name,
		MTU:           1500,
		Configuration: Configuration{MTU: 1500, Address: []netip.Prefix{netip.MustParsePrefix("10.123.41.2/24")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = tunnelDevice.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tunnelDevice.Close() })
	setRPFilter := func(value string) {
		for _, conf := range []string{"all", name} {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+conf+"/rp_filter", []byte(value), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	acceptReply := func(mode string) {
		_, err := netlink.RouteGetWithOptions(net.ParseIP("10.123.41.2"), &netlink.RouteGetOptions{Iif: name, SrcAddr: net.ParseIP("203.0.113.10")})
		if err != nil {
			t.Fatalf("%s reverse path filter dropped a reply on %s: %v", mode, name, err)
		}
	}
	// udev applies sysctl.d globs such as net.ipv4.conf.*.rp_filter = 1 after
	// the device appears, overriding the loose mode written at creation.
	setRPFilter("1")
	acceptReply("strict")
	// Loose mode still needs a route to the source.
	if err = netlink.RouteDel(defaultRoute); err != nil {
		t.Fatal(err)
	}
	setRPFilter("2")
	acceptReply("loose without a default route")
}

// Two endpoints construct their devices at initialization but create them
// only after their tunnels connect, so numbering must count names that are
// reserved but not created yet.
func TestSystemDeviceReservesInterfaceName(t *testing.T) {
	construct := func(t *testing.T, name string, prefix string) *systemDevice {
		t.Helper()
		device, err := newSystemDevice(Options{Context: context.Background(), Name: name, NamePrefix: prefix})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = device.Close() })
		return device
	}
	expectName := func(t *testing.T, device *systemDevice, want string) {
		t.Helper()
		if device.options.Name != want {
			t.Fatalf("got name %q, want %q", device.options.Name, want)
		}
	}
	t.Run("siblings", func(t *testing.T) {
		expectName(t, construct(t, "", "ptsa"), "ptsa0")
		expectName(t, construct(t, "", "ptsa"), "ptsa1")
	})
	t.Run("close releases", func(t *testing.T) {
		first := construct(t, "", "ptsb")
		expectName(t, first, "ptsb0")
		_ = first.Close()
		_ = first.Close()
		expectName(t, construct(t, "", "ptsb"), "ptsb0")
		expectName(t, construct(t, "", "ptsb"), "ptsb1")
	})
	t.Run("handoff commit", func(t *testing.T) {
		previous := construct(t, "", "ptsc")
		candidate := construct(t, "", "ptsc")
		expectName(t, candidate, "ptsc1")
		_ = previous.Close()
		expectName(t, construct(t, "", "ptsc"), "ptsc2")
	})
	t.Run("handoff rollback", func(t *testing.T) {
		previous := construct(t, "", "ptsd")
		candidate := construct(t, "", "ptsd")
		expectName(t, candidate, "ptsd1")
		_ = candidate.Close()
		expectName(t, previous, "ptsd0")
		expectName(t, construct(t, "", "ptsd"), "ptsd1")
	})
	t.Run("fixed name", func(t *testing.T) {
		previous := construct(t, "ptse0", "ptse")
		candidate := construct(t, "ptse0", "ptse")
		expectName(t, candidate, "ptse0")
		_ = previous.Close()
		sibling := construct(t, "", "ptse")
		expectName(t, sibling, "ptse1")
		_ = sibling.Close()
		_ = candidate.Close()
		expectName(t, construct(t, "", "ptse"), "ptse0")
	})
}

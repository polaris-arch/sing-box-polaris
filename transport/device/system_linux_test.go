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
	"github.com/sagernet/sing-box/log"
)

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
	options := Options{
		Context:         context.Background(),
		Logger:          log.NewNOPFactory().Logger(),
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
	if err = tunnelDevice.Close(); err != nil {
		t.Fatal(err)
	}
}

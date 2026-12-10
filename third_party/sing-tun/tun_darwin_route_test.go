//go:build darwin && !ios

package tun

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/sagernet/sing/common/control"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type routeTestMonitor struct {
	DefaultInterfaceMonitor
}

func (routeTestMonitor) RegisterMyInterface(string) {}

func startRouteTestTun(t *testing.T, address netip.Prefix, interfaceScope bool) (*NativeTun, func() error) {
	t.Helper()
	tunInterface, err := New(Options{
		Name:             CalculateInterfaceName(""),
		Inet4Address:     []netip.Prefix{address},
		MTU:              1500,
		InterfaceScope:   interfaceScope,
		InterfaceFinder:  control.NewDefaultInterfaceFinder(),
		InterfaceMonitor: routeTestMonitor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var (
		closeOnce sync.Once
		closeErr  error
	)
	closeTun := func() error {
		closeOnce.Do(func() { closeErr = tunInterface.Close() })
		return closeErr
	}
	t.Cleanup(func() { _ = closeTun() })
	if err = tunInterface.Start(); err != nil {
		t.Fatal(err)
	}
	return tunInterface.(*NativeTun), closeTun
}

// routeFlags returns the flags of the route to destination on the
// interface with the given index, and whether such a route exists.
func routeFlags(t *testing.T, destination netip.Addr, interfaceIndex int) (int, bool) {
	t.Helper()
	family := unix.AF_INET
	if destination.Is6() {
		family = unix.AF_INET6
	}
	rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		routeMessage := message.(*route.RouteMessage)
		if routeMessage.Index != interfaceIndex || len(routeMessage.Addrs) <= unix.RTAX_DST {
			continue
		}
		switch address := routeMessage.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			if netip.AddrFrom4(address.IP) == destination {
				return routeMessage.Flags, true
			}
		case *route.Inet6Addr:
			if netip.AddrFrom16(address.IP) == destination {
				return routeMessage.Flags, true
			}
		}
	}
	return 0, false
}

func logRoutes(t *testing.T, stage string) {
	output, _ := exec.Command("netstat", "-rn", "-f", "inet").CombinedOutput()
	t.Logf("%s: netstat -rn -f inet\n%s", stage, output)
}

// Run as root on a disposable macOS machine, e.g.
// sudo SING_TUN_DARWIN_ROUTE_TEST=1 ./tun.test -test.run InterfaceScopeRouteRemoval -test.v
func TestInterfaceScopeRouteRemovalKeepsPrimaryRoute(t *testing.T) {
	if os.Getenv("SING_TUN_DARWIN_ROUTE_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("requires SING_TUN_DARWIN_ROUTE_TEST=1 as root on a disposable macOS machine")
	}
	destination := netip.MustParseAddr("198.18.77.0")
	primary, _ := startRouteTestTun(t, netip.MustParsePrefix("198.18.77.1/24"), false)
	scoped, closeScoped := startRouteTestTun(t, netip.MustParsePrefix("198.18.77.2/24"), true)
	primaryInterface, err := net.InterfaceByName(primary.options.Name)
	if err != nil {
		t.Fatal(err)
	}
	scopedInterface, err := net.InterfaceByName(scoped.options.Name)
	if err != nil {
		t.Fatal(err)
	}
	logRoutes(t, "after start")
	if flags, found := routeFlags(t, destination, primaryInterface.Index); !found || flags&unix.RTF_IFSCOPE != 0 {
		t.Fatalf("missing primary route on %s (flags %#x)", primary.options.Name, flags)
	}
	if flags, found := routeFlags(t, destination, scopedInterface.Index); !found || flags&unix.RTF_IFSCOPE == 0 {
		t.Fatalf("missing scoped route on %s (flags %#x)", scoped.options.Name, flags)
	}

	unsetErr := scoped.unsetRoutes()
	logRoutes(t, "after unsetRoutes on "+scoped.options.Name)
	_, primaryKept := routeFlags(t, destination, primaryInterface.Index)
	_, scopedLeft := routeFlags(t, destination, scopedInterface.Index)
	t.Logf("unsetRoutes error: %v; primary route on %s kept: %v; scoped route on %s left: %v",
		unsetErr, primary.options.Name, primaryKept, scoped.options.Name, scopedLeft)
	if unsetErr != nil || !primaryKept || scopedLeft {
		t.Fatal("removing the scoped routes touched the wrong route")
	}

	if err = closeScoped(); err != nil {
		t.Fatal(err)
	}
	if _, found := routeFlags(t, destination, primaryInterface.Index); !found {
		t.Fatalf("primary route on %s removed by closing %s", primary.options.Name, scoped.options.Name)
	}
}

// A handoff recreates a utun name while the shared finder still caches the
// previous interface; the scoped route must follow the live index.
//
// sudo SING_TUN_DARWIN_ROUTE_TEST=1 ./tun.test -test.run InterfaceScopeRouteUsesLiveIndex -test.v
func TestInterfaceScopeRouteUsesLiveIndex(t *testing.T) {
	if os.Getenv("SING_TUN_DARWIN_ROUTE_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("requires SING_TUN_DARWIN_ROUTE_TEST=1 as root on a disposable macOS machine")
	}
	name := CalculateInterfaceName("")
	finder := control.NewDefaultInterfaceFinder()
	finder.UpdateInterfaces([]control.Interface{{Name: name, Index: 65000}})
	tunInterface, err := New(Options{
		Name:             name,
		Inet4Address:     []netip.Prefix{netip.MustParsePrefix("198.18.78.2/24")},
		MTU:              1500,
		InterfaceScope:   true,
		InterfaceFinder:  finder,
		InterfaceMonitor: routeTestMonitor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunInterface.Close()
	if err = tunInterface.Start(); err != nil {
		t.Fatal(err)
	}
	live, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if flags, found := routeFlags(t, netip.MustParseAddr("198.18.78.0"), live.Index); !found || flags&unix.RTF_IFSCOPE == 0 {
		t.Fatalf("missing scoped route on %s (flags %#x)", name, flags)
	}
}

func TestScopedDefaultsFollowExternalTunClose(t *testing.T) {
	if os.Getenv("SING_TUN_DARWIN_ROUTE_TEST") == "" || os.Geteuid() != 0 {
		t.Skip("requires SING_TUN_DARWIN_ROUTE_TEST=1 as root on a disposable macOS machine")
	}
	device, err := New(Options{
		Name:                      CalculateInterfaceName(""),
		MTU:                       1500,
		EXP_ExternalConfiguration: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })
	native := device.(*NativeTun)
	name, err := native.Name()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{name, "inet", "198.18.79.1", "198.18.79.1", "up"},
		{name, "inet6", "fd00:198:18:79::1/128"},
	} {
		if out, err := exec.Command("/sbin/ifconfig", args...).CombinedOutput(); err != nil {
			t.Fatalf("configure %s: %v: %s", name, err, out)
		}
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	check := func(v4, v6 bool) {
		t.Helper()
		for _, expected := range []struct {
			address netip.Addr
			present bool
		}{{netip.IPv4Unspecified(), v4}, {netip.IPv6Unspecified(), v6}} {
			flags, found := routeFlags(t, expected.address, iface.Index)
			if found != expected.present || found && flags&(unix.RTF_IFSCOPE|unix.RTF_GATEWAY) != unix.RTF_IFSCOPE {
				t.Fatalf("%s on %s: found=%v flags=%#x, want scoped direct route=%v", expected.address, name, found, flags, expected.present)
			}
		}
	}
	foreignRoute := func(ipv6, add bool) error {
		message := scopedDefaultMessage(iface, ipv6, add)
		message.Flags &^= scopedDefaultMark
		return writeRouteMessage(message)
	}
	if err = foreignRoute(true, true); err != nil {
		t.Fatal(err)
	}
	if err = native.SetScopedDefaultRoutes(true, true); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("pre-existing IPv6 route: %v, want EEXIST", err)
	}
	check(false, true)
	if err = native.SetScopedDefaultRoutes(false, false); err != nil {
		t.Fatal(err)
	}
	check(false, true)
	if err = foreignRoute(true, false); err != nil {
		t.Fatal(err)
	}
	if err = native.SetScopedDefaultRoutes(true, true); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if err = writeRouteMessage(scopedDefaultMessage(iface, true, false)); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	if err = native.SetScopedDefaultRoutes(true, true); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if err = writeRouteMessage(scopedDefaultMessage(iface, true, false)); err != nil {
		t.Fatal(err)
	}
	if err = foreignRoute(true, true); err != nil {
		t.Fatal(err)
	}
	if err = native.SetScopedDefaultRoutes(true, false); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if err = foreignRoute(true, false); err != nil {
		t.Fatal(err)
	}
	if err = native.SetScopedDefaultRoutes(true, true); err != nil {
		t.Fatal(err)
	}
	if err = native.SetScopedDefaultRoutes(true, false); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	done, closeResult := native.ScopedDefaultRoutesRetirement()
	if err = native.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if err = closeResult(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("device close did not retire the route owner")
	}
	check(false, false)
	if err = native.SetScopedDefaultRoutes(true, true); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late write after close: %v, want net.ErrClosed", err)
	}
}

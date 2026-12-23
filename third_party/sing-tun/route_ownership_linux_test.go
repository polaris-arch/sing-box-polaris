package tun

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

func ownershipRoute(table int) netlink.Route {
	return netlink.Route{Table: table, LinkIndex: 77, Dst: &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(24, 32)}, Gw: net.IP{10, 0, 0, 1}}
}

type linuxTunRouteTableFixture map[linuxTunRouteKey]netlink.Route

func (t linuxTunRouteTableFixture) list(table int) ([]netlink.Route, error) {
	var routes []netlink.Route
	for _, route := range t {
		if route.Table == table {
			routes = append(routes, route)
		}
	}
	return routes, nil
}

func (t linuxTunRouteTableFixture) add(route *netlink.Route) error {
	key := keyOfLinuxTunRoute(*route)
	if _, ok := t[key]; ok {
		return unix.EEXIST
	}
	t[key] = *route
	return nil
}

func (t linuxTunRouteTableFixture) remove(route *netlink.Route) error {
	key := keyOfLinuxTunRoute(*route)
	if _, ok := t[key]; !ok {
		return unix.ESRCH
	}
	delete(t, key)
	return nil
}

func TestOwnedRoutesNeverClaimsExistingOrUnattemptedRoutes(t *testing.T) {
	var owner ownedLinuxRoutes
	var deleted []int
	routes := []netlink.Route{ownershipRoute(100), ownershipRoute(101), ownershipRoute(102)}
	_, err := owner.replace(routes, nil, func(r *netlink.Route) error {
		if r.Table == 101 {
			return unix.EEXIST
		}
		return nil
	}, func(r *netlink.Route) error { deleted = append(deleted, r.Table); return nil })
	if !errors.Is(err, unix.EEXIST) || len(deleted) != 1 || deleted[0] != 100 || len(owner.routes) != 0 {
		t.Fatalf("foreign or unattempted route removed: deleted=%v debt=%v err=%v", deleted, owner.routes, err)
	}
}

func TestOwnedRoutesKeepExactReceiptsAndFailedDeletionDebt(t *testing.T) {
	var owner ownedLinuxRoutes
	routes := []netlink.Route{ownershipRoute(100), ownershipRoute(101)}
	if err := owner.install(routes, func(*netlink.Route) error { return nil }); err != nil {
		t.Fatal(err)
	}
	routes[0].Dst.IP[0] = 99
	routes[0].Gw[0] = 99
	failure := errors.New("delete failed")
	calls := 0
	err := owner.clear(func(r *netlink.Route) error {
		calls++
		if r.LinkIndex != 77 || r.Dst.IP[0] != 10 || r.Gw[0] != 10 {
			t.Error("receipt changed")
		}
		if r.Table == 100 {
			return failure
		}
		return nil
	})
	if !errors.Is(err, failure) || calls != 2 || len(owner.routes) != 1 {
		t.Fatalf("lost debt: %v", err)
	}
	added := false
	if err := owner.install([]netlink.Route{ownershipRoute(102)}, func(*netlink.Route) error { added = true; return nil }); err == nil || added {
		t.Fatal("installed over unresolved cleanup")
	}
	owner.closed = true
	if err := owner.clear(func(*netlink.Route) error { return unix.ESRCH }); err != nil || len(owner.routes) != 0 {
		t.Fatal("closed owner could not clear debt")
	}
	if _, err := owner.replace(nil, nil, nil, nil); err == nil {
		t.Fatal("closed owner reopened")
	}
}

func TestOwnedRoutesRollbackRetainsAddAndDeleteFailures(t *testing.T) {
	var owner ownedLinuxRoutes
	previous := ownershipRoute(3)
	if err := owner.install([]netlink.Route{previous}, func(*netlink.Route) error { return nil }); err != nil {
		t.Fatal(err)
	}
	addErr, delErr := errors.New("add"), errors.New("delete")
	_, err := owner.replace([]netlink.Route{previous, ownershipRoute(1), ownershipRoute(2)}, func(int) ([]netlink.Route, error) {
		return []netlink.Route{normalizeLinuxTunRoute(previous)}, nil
	}, func(r *netlink.Route) error {
		if r.Table == 2 {
			return addErr
		}
		return nil
	}, func(r *netlink.Route) error {
		if r.Table != 1 {
			t.Errorf("rollback tried to delete untouched route %d", r.Table)
		}
		return delErr
	})
	if !errors.Is(err, addErr) || !errors.Is(err, delErr) || len(owner.routes) != 2 || owner.routes[0].Table != 3 || owner.routes[1].Table != 1 {
		t.Fatalf("rollback lost evidence: routes=%v err=%v", owner.routes, err)
	}
}

func TestOwnedRouteUpdateLeavesUnchangedFamilyInstalled(t *testing.T) {
	old := ownershipRoute(100)
	next := old
	next.Dst = &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(25, 32)}
	ipv6 := old
	ipv6.Dst = defaultDestination(unix.AF_INET6)
	ipv6.Gw = net.ParseIP("2001:db8::1")
	var owner ownedLinuxRoutes
	if err := owner.install([]netlink.Route{old, ipv6}, func(*netlink.Route) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var changes []string
	add := func(r *netlink.Route) error { changes = append(changes, "+"+r.Dst.String()); return nil }
	remove := func(r *netlink.Route) error { changes = append(changes, "-"+r.Dst.String()); return nil }
	list := func(int) ([]netlink.Route, error) {
		live := slices.Clone(owner.routes)
		live[1].Family = unix.AF_INET6
		live[1].Flags = unix.RTNH_F_LINKDOWN
		live[1].Dst = nil // The kernel omits RTA_DST for a default route.
		return live, nil
	}
	if _, err := owner.replace([]netlink.Route{next, ipv6}, list, add, remove); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(changes, []string{"+10.0.0.0/25", "-10.0.0.0/24"}) {
		t.Fatalf("replacement removed retained coverage or added late: %v", changes)
	}
}

func TestOwnedRouteUpdateRestoresMissingRetainedCoverage(t *testing.T) {
	retained := ownershipRoute(100)
	retained.Dst = &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(64, 128)}
	retained.Gw = net.ParseIP("2001:db8::1")
	old := ownershipRoute(100)
	next := old
	next.Dst = &net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(25, 32)}
	for _, test := range []struct {
		name    string
		desired []netlink.Route
	}{
		{"split other range", []netlink.Route{retained, next}},
		{"unchanged options", []netlink.Route{retained, old}},
	} {
		t.Run(test.name, func(t *testing.T) {
			live := make(linuxTunRouteTableFixture)
			var owner ownedLinuxRoutes
			if err := owner.install([]netlink.Route{retained, old}, live.add); err != nil {
				t.Fatal(err)
			}
			delete(live, keyOfLinuxTunRoute(retained))
			reads := 0
			restore, err := owner.replace(test.desired, func(table int) ([]netlink.Route, error) {
				reads++
				return live.list(table)
			}, live.add, live.remove)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := live[keyOfLinuxTunRoute(retained)]; !ok {
				t.Fatal("successful update left retained route missing")
			}
			if _, ok := live[keyOfLinuxTunRoute(test.desired[1])]; !ok || reads != 1 || len(live) != 2 || len(owner.routes) != 2 {
				t.Fatalf("update did not preserve exact ownership: live=%v receipts=%v reads=%d", live, owner.routes, reads)
			}
			if err := restore(); err != nil {
				t.Fatal(err)
			}
			if _, ok := live[keyOfLinuxTunRoute(old)]; !ok || len(live) != 1 || len(owner.routes) != 1 {
				t.Fatal("compensation did not restore the prior live state", live, owner.routes)
			}
		})
	}
}

func TestOwnedRouteUpdateDoesNotAdoptForeignReplacement(t *testing.T) {
	retained := ownershipRoute(100)
	live := make(linuxTunRouteTableFixture)
	var owner ownedLinuxRoutes
	if err := owner.install([]netlink.Route{retained}, live.add); err != nil {
		t.Fatal(err)
	}
	key := keyOfLinuxTunRoute(retained)
	foreign := live[key]
	foreign.MTU = 1300
	live[key] = foreign
	if _, err := owner.replace([]netlink.Route{retained}, live.list, live.add, live.remove); !errors.Is(err, unix.EEXIST) {
		t.Fatal("foreign replacement was accepted as retained coverage", err)
	}
	if err := owner.clear(live.remove); err != nil || len(owner.routes) != 0 || live[key].MTU != foreign.MTU {
		t.Fatal("foreign replacement was retained for cleanup or removed", err)
	}
}

func TestOwnedRouteUpdateKeepsReceiptsOnReadFailure(t *testing.T) {
	routes := []netlink.Route{ownershipRoute(100), ownershipRoute(101)}
	var owner ownedLinuxRoutes
	if err := owner.install(routes, func(*netlink.Route) error { return nil }); err != nil {
		t.Fatal(err)
	}
	denied := errors.New("route read denied")
	mutate := func(*netlink.Route) error {
		t.Fatal("mutated a table after an incomplete read")
		return nil
	}
	_, err := owner.replace(routes, func(table int) ([]netlink.Route, error) {
		if table == 101 {
			return nil, denied
		}
		return nil, nil
	}, mutate, mutate)
	if !errors.Is(err, denied) || len(owner.routes) != 2 {
		t.Fatal("incomplete read changed ownership receipts", err, owner.routes)
	}
}

func TestOwnedRouteUpdateRollsBackOnlySuccessfulDeletes(t *testing.T) {
	old, externallyRemoved, rejected, next := ownershipRoute(100), ownershipRoute(101), ownershipRoute(102), ownershipRoute(103)
	live := make(linuxTunRouteTableFixture)
	var owner ownedLinuxRoutes
	if err := owner.install([]netlink.Route{old, externallyRemoved, rejected}, live.add); err != nil {
		t.Fatal(err)
	}
	denied := errors.New("delete denied")
	_, err := owner.replace([]netlink.Route{next}, live.list, live.add, func(route *netlink.Route) error {
		switch route.Table {
		case 101:
			delete(live, keyOfLinuxTunRoute(*route))
			return unix.ESRCH
		case 102:
			return denied
		default:
			return live.remove(route)
		}
	})
	if !errors.Is(err, denied) || len(owner.routes) != 2 || len(live) != 2 ||
		live[keyOfLinuxTunRoute(old)].Table != old.Table || live[keyOfLinuxTunRoute(rejected)].Table != rejected.Table {
		t.Fatal("rollback did not leave only the routes it could actually restore", err, owner.routes, live)
	}
}

func TestRouteUpdateCannotMoveNativeOwnership(t *testing.T) {
	base := Options{Name: "owned", NetNs: "original"}
	for _, mutate := range []func(*Options){
		func(o *Options) { o.Name = "other" },
		func(o *Options) { o.NetNs = "other" },
		func(o *Options) { o.FileDescriptor = 99 },
		func(o *Options) { o.EXP_ExternalConfiguration = true },
	} {
		tun := &NativeTun{options: base}
		next := base
		mutate(&next)
		if err := tun.UpdateRouteOptions(next); err == nil {
			t.Fatal("device ownership changed")
		}
		if tun.options.Name != base.Name || tun.options.NetNs != base.NetNs {
			t.Fatal("failed update published options")
		}
	}
}

func TestClosedNativeTunRejectsRouteUpdate(t *testing.T) {
	tun := &NativeTun{options: Options{Name: "owned"}, ownedRoutes: ownedLinuxRoutes{closed: true}}
	next := tun.options
	next.AutoRoute = true
	if err := tun.UpdateRouteOptions(next); err == nil {
		t.Fatal("closed native owner accepted route update")
	}
	if tun.options.AutoRoute {
		t.Fatal("closed owner published changed options")
	}
}

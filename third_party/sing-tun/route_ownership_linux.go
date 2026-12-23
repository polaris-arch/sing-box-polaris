package tun

import (
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"

	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// Only successful adds establish ownership. Regenerated desired routes and
// EEXIST are not proof that this instance installed a route. Callers serialize
// this state with NativeTun.routeAccess. Identical external replacement cannot
// be distinguished by the kernel selector and remains outside this guarantee.
type ownedLinuxRoutes struct {
	routes []netlink.Route
	closed bool
}

// The production builder emits Dst, Gw, LinkIndex and Table. Copy its mutable
// IP storage so a later options update cannot change a cleanup receipt.
func cloneOwnedRoute(route netlink.Route) netlink.Route {
	if route.Dst != nil {
		route.Dst = &net.IPNet{IP: append(net.IP(nil), route.Dst.IP...), Mask: append(net.IPMask(nil), route.Dst.Mask...)}
	}
	route.Gw = append(net.IP(nil), route.Gw...)
	return route
}

func (o *ownedLinuxRoutes) install(routes []netlink.Route, add func(*netlink.Route) error) error {
	if o.closed {
		return errors.New("routing route owner is closed")
	}
	if len(o.routes) != 0 {
		return errors.New("previous owned routes have not been removed")
	}
	for i := range routes {
		if err := o.add(normalizeLinuxTunRoute(routes[i]), add); err != nil {
			return fmt.Errorf("add route %d/%d: %w", i, len(routes), err)
		}
	}
	return nil
}

func (o *ownedLinuxRoutes) add(route netlink.Route, add func(*netlink.Route) error) error {
	route = cloneOwnedRoute(route)
	if err := add(&route); err != nil {
		return err
	}
	o.routes = append(o.routes, route)
	return nil
}

func (o *ownedLinuxRoutes) clear(remove func(*netlink.Route) error) error {
	return o.removeUnless(nil, remove)
}

func (o *ownedLinuxRoutes) removeUnless(keep func(netlink.Route) bool, remove func(*netlink.Route) error) error {
	var failures []error
	remaining := o.routes[:0]
	for _, receipt := range o.routes {
		if keep != nil && keep(receipt) {
			remaining = append(remaining, receipt)
			continue
		}
		route := cloneOwnedRoute(receipt)
		err := remove(&route)
		if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			continue
		}
		remaining = append(remaining, receipt)
		failures = append(failures, fmt.Errorf("remove owned route table %d link %d: %w", receipt.Table, receipt.LinkIndex, err))
	}
	clear(o.routes[len(remaining):])
	o.routes = remaining
	return errors.Join(failures...)
}

type linuxTunRouteKey struct {
	destination string
	gateway     string
	linkIndex   int
	table       int
}

func keyOfLinuxTunRoute(route netlink.Route) linuxTunRouteKey {
	destination := route.Dst
	if destination == nil {
		destination = defaultDestination(route.Family)
	}
	return linuxTunRouteKey{destination.String(), route.Gw.String(), route.LinkIndex, route.Table}
}

func normalizeLinuxTunRoute(route netlink.Route) netlink.Route {
	// Make RouteAdd's defaults explicit for readback and RouteDel.
	if route.Table == 0 {
		route.Table = unix.RT_TABLE_MAIN
	}
	route.Type = unix.RTN_UNICAST
	route.Protocol = unix.RTPROT_BOOT
	return normalizeRedirectReceipt(route)
}

// A receipt records a successful add. It only authorizes retaining or removing
// a route if an exact match is still present in the managed table.
func (o *ownedLinuxRoutes) retainLive(list func(int) ([]netlink.Route, error)) error {
	tables := make(map[int]map[linuxTunRouteKey][]netlink.Route)
	retained := make([]netlink.Route, 0, len(o.routes))
	for _, receipt := range o.routes {
		live := tables[receipt.Table]
		if live == nil {
			routes, err := list(receipt.Table)
			if err != nil {
				return fmt.Errorf("list owned route table %d: %w", receipt.Table, err)
			}
			live = make(map[linuxTunRouteKey][]netlink.Route, len(routes))
			for _, route := range routes {
				key := keyOfLinuxTunRoute(route)
				live[key] = append(live[key], route)
			}
			tables[receipt.Table] = live
		}
		expected, _ := cloneBypassRoute(receipt) // Native TUN installs only plain routes.
		if slices.ContainsFunc(live[keyOfLinuxTunRoute(receipt)], func(route netlink.Route) bool {
			if route.Type != receipt.Type || route.Protocol != receipt.Protocol {
				return false
			}
			actual, err := cloneBypassRoute(route)
			return err == nil && reflect.DeepEqual(expected, actual)
		}) {
			retained = append(retained, receipt)
		}
	}
	o.routes = retained
	return nil
}

// On success the caller can invoke the returned compensation once while it
// still holds routeAccess, if a later routing rule update fails.
func (o *ownedLinuxRoutes) replace(routes []netlink.Route, list func(int) ([]netlink.Route, error), add, remove func(*netlink.Route) error) (func() error, error) {
	if o.closed {
		return nil, errors.New("routing route owner is closed")
	}
	if err := o.retainLive(list); err != nil {
		return nil, err
	}
	installed := make(map[linuxTunRouteKey]bool, len(o.routes))
	for _, route := range o.routes {
		installed[keyOfLinuxTunRoute(route)] = true
	}
	wanted := make(map[linuxTunRouteKey]bool, len(routes))
	added := make(map[linuxTunRouteKey]bool)
	var removed []netlink.Route
	restore := func() error {
		var failures []error
		for _, route := range removed {
			if err := o.add(route, add); err != nil {
				failures = append(failures, fmt.Errorf("restore owned route table %d link %d: %w", route.Table, route.LinkIndex, err))
			}
		}
		failures = append(failures, o.removeUnless(func(route netlink.Route) bool { return !added[keyOfLinuxTunRoute(route)] }, remove))
		return errors.Join(failures...)
	}
	// Add new coverage before taking obsolete coverage away. Track only
	// successful changes so compensation restores the actual previous state.
	for i, route := range routes {
		route = normalizeLinuxTunRoute(route)
		key := keyOfLinuxTunRoute(route)
		wanted[key] = true
		if installed[key] {
			continue
		}
		if err := o.add(route, add); err != nil {
			return nil, errors.Join(fmt.Errorf("add route %d/%d: %w", i+1, len(routes), err), restore())
		}
		added[key] = true
		installed[key] = true
	}
	err := o.removeUnless(func(route netlink.Route) bool { return wanted[keyOfLinuxTunRoute(route)] }, func(route *netlink.Route) error {
		err := remove(route)
		if err == nil {
			removed = append(removed, *route)
		}
		return err
	})
	if err != nil {
		return nil, errors.Join(err, restore())
	}
	return restore, nil
}

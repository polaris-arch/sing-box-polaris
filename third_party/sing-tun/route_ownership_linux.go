package tun

import (
	"errors"
	"fmt"
	"net"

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
		route := cloneOwnedRoute(routes[i])
		if err := add(&route); err != nil {
			return fmt.Errorf("add route %d/%d: %w", i, len(routes), err)
		}
		o.routes = append(o.routes, route)
	}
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
	return linuxTunRouteKey{route.Dst.String(), route.Gw.String(), route.LinkIndex, route.Table}
}

func (o *ownedLinuxRoutes) replace(routes []netlink.Route, add, remove func(*netlink.Route) error) error {
	if o.closed {
		return errors.New("routing route owner is closed")
	}
	installed := make(map[linuxTunRouteKey]bool, len(o.routes))
	for _, route := range o.routes {
		installed[keyOfLinuxTunRoute(route)] = true
	}
	wanted := make(map[linuxTunRouteKey]bool, len(routes))
	previous := len(o.routes)
	// Add new coverage before taking obsolete coverage away. Roll back only
	// additions if an add fails. Failed deletes stay charged to this owner.
	for i, route := range routes {
		key := keyOfLinuxTunRoute(route)
		wanted[key] = true
		if installed[key] {
			continue
		}
		cloned := cloneOwnedRoute(route)
		if err := add(&cloned); err != nil {
			added := ownedLinuxRoutes{routes: o.routes[previous:]}
			rollbackErr := added.clear(remove)
			o.routes = o.routes[:previous+len(added.routes)]
			return errors.Join(fmt.Errorf("add route %d/%d: %w", i+1, len(routes), err), rollbackErr)
		}
		installed[key] = true
		o.routes = append(o.routes, cloned)
	}
	return o.removeUnless(func(route netlink.Route) bool { return wanted[keyOfLinuxTunRoute(route)] }, remove)
}

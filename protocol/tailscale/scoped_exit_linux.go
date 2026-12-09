//go:build with_tailscale && linux && !android

package tailscale

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"

	"golang.org/x/sys/unix"
)

// The table is selected only for sockets explicitly bound to the Tailscale
// interface. A detached rule outlives its TUN, so tag it for recovery by the
// next owner of the same interface. Keep defaults out of the main table.
const (
	scopedExitTable    = 7732
	scopedExitProtocol = 246
)

type scopedExitFamily struct {
	route      netlink.Route
	rule       *netlink.Rule
	routeOwned bool
	ruleOwned  bool
}

type systemExitRouteOwner struct {
	mu       sync.Mutex
	closed   bool
	families [2]scopedExitFamily
}

func newSystemExitRoute(scope *adapter.Scope, device tun.Tun) (*scopedExitRoute, error) {
	name, err := device.Name()
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	owner := &systemExitRouteOwner{}
	for i, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rule := netlink.NewRule()
		rule.Family, rule.Priority, rule.Table = family, scopedExitTable, scopedExitTable
		rule.OifName, rule.Protocol = iface.Name, scopedExitProtocol
		destination := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
		routeScope := netlink.SCOPE_LINK
		if family == unix.AF_INET6 {
			destination = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
			routeScope = netlink.SCOPE_UNIVERSE
		}
		owner.families[i] = scopedExitFamily{
			rule: rule,
			route: netlink.Route{
				LinkIndex: iface.Index, Dst: destination, Scope: routeScope,
				Table: scopedExitTable, Protocol: scopedExitProtocol,
			},
		}
	}
	closed := make(chan struct{})
	var closeErr error
	scope.Add(func() error {
		closeErr = owner.close()
		close(closed)
		return closeErr
	})
	return &scopedExitRoute{set: owner.set, closed: closed, result: func() error { return closeErr }}, nil
}

func (o *systemExitRouteOwner) set(enabled, ipv6 bool) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return net.ErrClosed
	}
	wanted := 0
	if enabled {
		wanted = 1
		if ipv6 {
			wanted = 2
		}
	}
	var newFamilies []*scopedExitFamily
	for i := range o.families {
		family := &o.families[i]
		switch {
		case i >= wanted:
			if err := family.remove(); err != nil {
				return err
			}
		case !family.routeOwned || !family.ruleOwned:
			// An incomplete rollback must be cleared before claiming the family again.
			if err := family.remove(); err != nil {
				return err
			}
			newFamilies = append(newFamilies, family)
		}
	}
	if err := installScopedExitFamilies(newFamilies); err != nil {
		for _, family := range newFamilies {
			err = errors.Join(err, family.remove())
		}
		return err
	}
	return nil
}

func installScopedExitFamilies(families []*scopedExitFamily) error {
	for _, family := range families {
		if err := netlink.RouteAdd(&family.route); err != nil {
			return fmt.Errorf("add scoped Tailscale default route: %w", err)
		}
		family.routeOwned = true
	}
	for _, family := range families {
		// After acquiring the native route, retire marked rules left by a dead TUN.
		rule := family.rule
		existing, err := netlink.RuleList(rule.Family)
		if err != nil {
			return fmt.Errorf("read scoped Tailscale policy rules: %w", err)
		}
		for _, entry := range existing {
			if entry.OifName == rule.OifName && entry.Table == rule.Table &&
				entry.Priority == rule.Priority && entry.Protocol == rule.Protocol {
				if err = netlink.RuleDel(rule); err != nil {
					return fmt.Errorf("retire old scoped Tailscale rule: %w", err)
				}
			}
		}
		if err = netlink.RuleAdd(rule); err != nil {
			return fmt.Errorf("add scoped Tailscale policy rule: %w", err)
		}
		family.ruleOwned = true
	}
	return nil
}

func (f *scopedExitFamily) remove() error {
	var result error
	if f.ruleOwned {
		err := netlink.RuleDel(f.rule)
		if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			f.ruleOwned = false
		} else {
			result = fmt.Errorf("remove scoped Tailscale policy rule: %w", err)
		}
	}
	if f.routeOwned {
		err := netlink.RouteDel(&f.route)
		if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV) {
			f.routeOwned = false
		} else {
			result = errors.Join(result, fmt.Errorf("remove scoped Tailscale default route: %w", err))
		}
	}
	return result
}

func (o *systemExitRouteOwner) close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	return errors.Join(o.families[1].remove(), o.families[0].remove())
}

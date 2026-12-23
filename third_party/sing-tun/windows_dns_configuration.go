package tun

import (
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

// Windows address-family values. NativeTun passes these to winipcfg unchanged.
const (
	windowsDNSIPv4 uint16 = 2
	windowsDNSIPv6 uint16 = 23
)

// Windows has no per-interface routing table, so an interface scoped device
// without auto route gets an on-link default route that only sockets bound to
// it select: IP_UNICAST_IF keeps a bound socket on the routes of its
// interface, and the highest metrics keep every unbound socket on the main TUN
// or the physical interface. The route metric stays high when a RAS redial
// resets the interface metric to automatic.
const (
	windowsScopedInterfaceMetric uint32 = 9999
	windowsScopedRouteMetric     uint32 = 9999
)

func (o *Options) windowsScopedRoute() bool {
	return o.InterfaceScope && !o.AutoRoute && !o.EXP_ExternalConfiguration
}

// The live adapter keeps its gateways. Add new coverage before removing only
// the prefixes we installed. Each successful operation is recorded immediately
// so the TUN transaction can compensate even after a partial failure.
type windowsAutoRoutes map[netip.Prefix]struct{}

func (owned windowsAutoRoutes) replace(options *Options, prefixes []netip.Prefix,
	present func(netip.Prefix, netip.Addr) (bool, error),
	add func(netip.Prefix, netip.Addr, uint32) error,
	remove func(netip.Prefix, netip.Addr) error,
) error {
	v4, v6 := options.Inet4GatewayAddr(), options.Inet6GatewayAddr()
	gateway := func(prefix netip.Prefix) netip.Addr {
		if prefix.Addr().Is4() {
			return v4
		}
		return v6
	}
	// A receipt proves who added the route, not that the row is still there.
	for prefix := range owned {
		found, err := present(prefix, gateway(prefix))
		if err != nil {
			return E.Cause(err, "read TUN route ", prefix)
		}
		if !found {
			delete(owned, prefix)
		}
	}
	wanted := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		wanted[prefix] = struct{}{}
		if _, ok := owned[prefix]; ok {
			continue
		}
		if err := add(prefix, gateway(prefix), 0); err != nil {
			return E.Cause(err, "add TUN route ", prefix)
		}
		owned[prefix] = struct{}{}
	}
	for prefix := range owned {
		if _, ok := wanted[prefix]; ok {
			continue
		}
		if err := remove(prefix, gateway(prefix)); err != nil {
			return E.Cause(err, "delete TUN route ", prefix)
		}
		delete(owned, prefix)
	}
	return nil
}

// windowsScopedDefaultRoutes returns one default route per configured address
// family. The device adds them at start and removes those routes at close.
func windowsScopedDefaultRoutes(options *Options) []netip.Prefix {
	if !options.windowsScopedRoute() {
		return nil
	}
	var routes []netip.Prefix
	if len(options.Inet4Address) > 0 {
		routes = append(routes, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
	}
	if len(options.Inet6Address) > 0 {
		routes = append(routes, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
	}
	return routes
}

type windowsAddressDNSOperations struct {
	setAddresses func(uint16, []netip.Prefix) error
	resolveDNS   func(*Options, uint16) ([]netip.Addr, error)
	setDNS       func(uint16, []netip.Addr, []string) error
}

func resolveWindowsDNSAddress(options *Options, family uint16) ([]netip.Addr, error) {
	if family == windowsDNSIPv4 {
		return options.Inet4DNSAddress()
	}
	return options.Inet6DNSAddress()
}

// configureWindowsAddressesAndDNS preserves IPv4-before-IPv6 failure ordering.
// AutoRoute=false still configures addresses and clears the interface DNS list.
func configureWindowsAddressesAndDNS(options *Options, operations windowsAddressDNSOperations) error {
	if options.EXP_ExternalConfiguration {
		return nil
	}
	for _, family := range []struct {
		value     uint16
		name      string
		addresses []netip.Prefix
	}{
		{windowsDNSIPv4, "ipv4", options.Inet4Address},
		{windowsDNSIPv6, "ipv6", options.Inet6Address},
	} {
		if len(family.addresses) == 0 {
			continue
		}
		if err := operations.setAddresses(family.value, family.addresses); err != nil {
			return E.Cause(err, "set ", family.name, " address")
		}
		var dnsServers []netip.Addr
		if options.AutoRoute && options.DNSModeOrDefault() != DNSModeDisabled {
			var err error
			dnsServers, err = operations.resolveDNS(options, family.value)
			if err != nil {
				return err
			}
		}
		if err := operations.setDNS(family.value, dnsServers, nil); err != nil {
			return E.Cause(err, "set ", family.name, " dns")
		}
	}
	return nil
}

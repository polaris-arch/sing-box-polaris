package tun

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ranges"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.TunInboundOptions](registry, C.TypeTun, NewInbound)
}

// ReservesLinuxRuntimeFlow enables GSO on the managed TUN before its first mesh
// endpoint joins, so later edits can retain the original interface and flows.
func ReservesLinuxRuntimeFlow(tag string, options *option.TunInboundOptions) bool {
	return C.IsLinux && !C.IsAndroid && tag == "tun-in" &&
		options.InterfaceName == "polaris-tun0" && options.NetNs == ""
}

type Inbound struct {
	runtime                 *runtimeTunState
	runtimePhysical         *runtimeTunPhysical
	coldNative              *runtimeTunState
	tag                     string
	ctx                     context.Context
	router                  adapter.Router
	networkManager          adapter.NetworkManager
	logger                  log.ContextLogger
	tunOptions              tun.Options
	udpTimeout              time.Duration
	udpMapping              tun.NATMapping
	udpFiltering            tun.NATFiltering
	udpNATMax               uint32
	dnsHijackAddress        []netip.Addr
	stack                   string
	tunIf                   tun.Tun
	tunStack                tun.Stack
	stackShutdown           *stackShutdown
	platformInterface       adapter.PlatformInterface
	usePlatformInterface    bool
	platformOptions         option.TunPlatformOptions
	enableAutoRedirect      bool
	usePlatformAutoRedirect bool
	disableNFTables         bool
	autoRedirect            tun.AutoRedirect
	autoRedirectClose       func() error
	natHoldAccess           sync.Mutex
	natHold                 func() error
	natHoldUsers            int
	natHoldRoutes           []func() error
	conntrackHold           func() error
	keepsDevice             bool
	routeRuleSet            []adapter.RuleSet
	routeExcludeRuleSet     []adapter.RuleSet
	routeAddressSetAccess   sync.RWMutex
	routeAddressSet         []*netipx.IPSet
	routeExcludeAddressSet  []*netipx.IPSet
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TunInboundOptions) (adapter.Inbound, error) {
	//nolint:staticcheck
	if len(options.Inet4Address) > 0 || len(options.Inet6Address) > 0 ||
		len(options.Inet4RouteAddress) > 0 || len(options.Inet6RouteAddress) > 0 ||
		len(options.Inet4RouteExcludeAddress) > 0 || len(options.Inet6RouteExcludeAddress) > 0 {
		return nil, E.New("legacy tun address fields are deprecated in sing-box 1.10.0 and removed in sing-box 1.12.0")
	}
	//nolint:staticcheck
	if options.GSO {
		return nil, E.New("GSO option in tun is deprecated in sing-box 1.11.0 and removed in sing-box 1.12.0")
	}
	//nolint:staticcheck
	if options.InboundOptions != (option.InboundOptions{}) {
		return nil, E.New("legacy inbound fields are deprecated in sing-box 1.11.0 and removed in sing-box 1.13.0, checkout migration: https://sing-box.sagernet.org/migration/#migrate-legacy-inbound-fields-to-rule-actions")
	}
	if options.Stack != "" {
		deprecated.Report(ctx, deprecated.OptionTunStack)
	}
	stack := options.Stack
	if !tun.WithGVisor && (stack == "gvisor" || stack == "mixed") {
		stack = ""
	}

	address := options.Address
	inet4Address := common.Filter(address, func(it netip.Prefix) bool {
		return it.Addr().Is4()
	})
	inet6Address := common.Filter(address, func(it netip.Prefix) bool {
		return it.Addr().Is6()
	})

	routeAddress := options.RouteAddress
	inet4RouteAddress := common.Filter(routeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is4()
	})
	inet6RouteAddress := common.Filter(routeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is6()
	})

	routeExcludeAddress := options.RouteExcludeAddress
	inet4RouteExcludeAddress := common.Filter(routeExcludeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is4()
	})
	inet6RouteExcludeAddress := common.Filter(routeExcludeAddress, func(it netip.Prefix) bool {
		return it.Addr().Is6()
	})

	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	usePlatformInterface := platformInterface != nil && platformInterface.UsePlatformInterface()
	if options.NetNs != "" && !C.IsLinux {
		return nil, E.New("`netns` is only supported on Linux")
	}
	if distribution, ok := platformInterface.(interface{ UnderAppStore() bool }); len(options.LoopbackAddress) > 0 && ok && distribution.UnderAppStore() {
		return nil, E.New("`loopback_address` is not available in App Store builds")
	}
	tunMTU := options.MTU
	if tunMTU == 0 {
		if platformInterface != nil && platformInterface.UnderNetworkExtension() {
			// In Network Extension, when MTU exceeds 4064 (4096-UTUN_IF_HEADROOM_SIZE), the performance of tun will drop significantly, which may be a system bug.
			tunMTU = 4064
		} else if C.IsAndroid {
			// Some Android devices report ENOBUFS when using MTU 65535
			tunMTU = 9000
		} else {
			tunMTU = 65535
		}
	}
	var enableGSO bool
	if C.IsLinux && !usePlatformInterface {
		switch stack {
		case "", "go", "gvisor":
			enableGSO = tunMTU < 49152
		}
	}
	managedLinuxTun := ReservesLinuxRuntimeFlow(tag, &options)
	if platformInterface == nil && adapter.IsRuntimePreparation(ctx) && managedLinuxTun {
		enableGSO = true
	}
	if options.MultiQueue {
		if !C.IsLinux || usePlatformInterface {
			return nil, E.New("`multi_queue` is only supported on Linux")
		}
		switch options.Stack {
		case "", "go":
		default:
			return nil, E.New("`multi_queue` requires sing-tun's own TCP/IP stack, remove `stack` to use it")
		}
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	var err error
	includeUID := uidToRange(options.IncludeUID)
	if len(options.IncludeUIDRange) > 0 {
		includeUID, err = parseRange(includeUID, options.IncludeUIDRange)
		if err != nil {
			return nil, E.Cause(err, "parse include_uid_range")
		}
	}
	excludeUID := uidToRange(options.ExcludeUID)
	if len(options.ExcludeUIDRange) > 0 {
		excludeUID, err = parseRange(excludeUID, options.ExcludeUIDRange)
		if err != nil {
			return nil, E.Cause(err, "parse exclude_uid_range")
		}
	}

	tableIndex := options.IPRoute2TableIndex
	if tableIndex == 0 && options.AutoRoute {
		tableIndex = tun.DefaultIPRoute2TableIndex
	}
	ruleIndex := options.IPRoute2RuleIndex
	if ruleIndex == 0 {
		ruleIndex = tun.DefaultIPRoute2RuleIndex
	}
	autoRedirectFallbackRuleIndex := options.AutoRedirectFallbackRuleIndex
	if autoRedirectFallbackRuleIndex == 0 {
		autoRedirectFallbackRuleIndex = tun.DefaultIPRoute2AutoRedirectFallbackRuleIndex
	}
	nfQueue := options.AutoRedirectNFQueue
	if nfQueue == 0 {
		nfQueue = tun.DefaultAutoRedirectNFQueue
	}
	var includeMACAddress []net.HardwareAddr
	for i, macString := range options.IncludeMACAddress {
		mac, macErr := net.ParseMAC(macString)
		if macErr != nil {
			return nil, E.Cause(macErr, "parse include_mac_address[", i, "]")
		}
		includeMACAddress = append(includeMACAddress, mac)
	}
	var excludeMACAddress []net.HardwareAddr
	for i, macString := range options.ExcludeMACAddress {
		mac, macErr := net.ParseMAC(macString)
		if macErr != nil {
			return nil, E.Cause(macErr, "parse exclude_mac_address[", i, "]")
		}
		excludeMACAddress = append(excludeMACAddress, mac)
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	inbound := &Inbound{
		tag:            tag,
		ctx:            ctx,
		router:         router,
		networkManager: networkManager,
		logger:         logger,
		tunOptions: tun.Options{
			Name:                                  options.InterfaceName,
			NetNs:                                 options.NetNs,
			MTU:                                   tunMTU,
			GSO:                                   enableGSO,
			MultiQueue:                            options.MultiQueue,
			Inet4Address:                          inet4Address,
			Inet6Address:                          inet6Address,
			LinuxResolvedExternal:                 options.LinuxResolvedExternal,
			PreserveHostForwarding:                managedLinuxTun,
			DNSMode:                               options.DNSMode,
			DNSAddress:                            options.DNSAddress,
			AutoRoute:                             options.AutoRoute,
			IPRoute2TableIndex:                    tableIndex,
			IPRoute2RuleIndex:                     ruleIndex,
			IPRoute2AutoRedirectFallbackRuleIndex: autoRedirectFallbackRuleIndex,
			AutoRedirectInputMark:                 uint32(options.AutoRedirectInputMark),
			AutoRedirectOutputMark:                uint32(options.AutoRedirectOutputMark),
			AutoRedirectResetMark:                 uint32(options.AutoRedirectResetMark),
			AutoRedirectNFQueue:                   nfQueue,
			ExcludeMPTCP:                          options.ExcludeMPTCP,
			Inet4LoopbackAddress:                  common.Filter(options.LoopbackAddress, netip.Addr.Is4),
			Inet6LoopbackAddress:                  common.Filter(options.LoopbackAddress, netip.Addr.Is6),
			StrictRoute:                           options.StrictRoute,
			IncludeInterface:                      options.IncludeInterface,
			ExcludeInterface:                      options.ExcludeInterface,
			Inet4RouteAddress:                     inet4RouteAddress,
			Inet6RouteAddress:                     inet6RouteAddress,
			Inet4RouteExcludeAddress:              inet4RouteExcludeAddress,
			Inet6RouteExcludeAddress:              inet6RouteExcludeAddress,
			IncludeUID:                            includeUID,
			ExcludeUID:                            excludeUID,
			IncludeAndroidUser:                    options.IncludeAndroidUser,
			IncludePackage:                        options.IncludePackage,
			ExcludePackage:                        options.ExcludePackage,
			IncludeMACAddress:                     includeMACAddress,
			ExcludeMACAddress:                     excludeMACAddress,
			InterfaceMonitor:                      networkManager.InterfaceMonitor(),
			Logger:                                logger,
			EXP_MultiPendingPackets:               C.IsDarwin,
		},
		udpTimeout:           udpTimeout,
		udpMapping:           tun.NATMapping(options.UDPMapping),
		udpFiltering:         tun.NATFiltering(options.UDPFiltering),
		udpNATMax:            options.UDPNATMax,
		stack:                stack,
		platformInterface:    platformInterface,
		usePlatformInterface: usePlatformInterface,
		platformOptions:      common.PtrValueOrDefault(options.Platform),
		keepsDevice:          runtimeKeepsDevice(options),
	}
	for _, routeAddressSet := range options.RouteAddressSet {
		ruleSet, loaded := router.RuleSet(routeAddressSet)
		if !loaded {
			return nil, E.New("parse route_address_set: rule-set not found: ", routeAddressSet)
		}
		inbound.routeRuleSet = append(inbound.routeRuleSet, ruleSet)
	}
	for _, routeExcludeAddressSet := range options.RouteExcludeAddressSet {
		ruleSet, loaded := router.RuleSet(routeExcludeAddressSet)
		if !loaded {
			return nil, E.New("parse route_exclude_address_set: rule-set not found: ", routeExcludeAddressSet)
		}
		inbound.routeExcludeRuleSet = append(inbound.routeExcludeRuleSet, ruleSet)
	}
	disableNFTables, parseErr := strconv.ParseBool(os.Getenv("DISABLE_NFTABLES"))
	inbound.disableNFTables = parseErr == nil && disableNFTables
	if options.AutoRedirect {
		if !options.AutoRoute {
			return nil, E.New("`auto_route` is required by `auto_redirect`")
		}
		if !C.IsLinux {
			return nil, E.New("`auto_redirect` is only supported on Linux")
		}
		inbound.enableAutoRedirect = true
		inbound.usePlatformAutoRedirect = platformInterface != nil && platformInterface.UsePlatformAutoRedirect()
		inbound.tunOptions.AutoRedirectMarkMode = true
		if !inbound.usePlatformAutoRedirect && options.NetNs == "" {
			err = networkManager.RegisterAutoRedirectOutputMark(inbound.tunOptions.AutoRedirectOutputMarkOrDefault())
			if err != nil {
				return nil, err
			}
		}
	}
	if adapter.IsRuntimePreparation(ctx) {
		physical, _ := ctx.Value(runtimePhysicalTunKey{}).(bool)
		if !physical {
			if err := inbound.initializeRuntimeTun(options); err != nil {
				return nil, err
			}
		}
	}
	return inbound, nil
}

func uidToRange(uidList badoption.Listable[uint32]) []ranges.Range[uint32] {
	return common.Map(uidList, func(uid uint32) ranges.Range[uint32] {
		return ranges.NewSingle(uid)
	})
}

func parseRange(uidRanges []ranges.Range[uint32], rangeList []string) ([]ranges.Range[uint32], error) {
	for _, uidRange := range rangeList {
		if !strings.Contains(uidRange, ":") {
			return nil, E.New("missing ':' in range: ", uidRange)
		}
		subIndex := strings.Index(uidRange, ":")
		if subIndex == 0 {
			return nil, E.New("missing range start: ", uidRange)
		} else if subIndex == len(uidRange)-1 {
			return nil, E.New("missing range end: ", uidRange)
		}
		var start, end uint64
		var err error
		start, err = strconv.ParseUint(uidRange[:subIndex], 0, 32)
		if err != nil {
			return nil, E.Cause(err, "parse range start")
		}
		end, err = strconv.ParseUint(uidRange[subIndex+1:], 0, 32)
		if err != nil {
			return nil, E.Cause(err, "parse range end")
		}
		uidRanges = append(uidRanges, ranges.New(uint32(start), uint32(end)))
	}
	return uidRanges, nil
}

func (t *Inbound) Type() string {
	return C.TypeTun
}

func (t *Inbound) Tag() string {
	return t.tag
}

func (t *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if t.runtime != nil {
		return t.PrepareRuntime(stage, scope)
	}
	switch stage {
	case adapter.StartStateInitialize:
		if t.tunOptions.DNSModeOrDefault() != tun.DNSModeDisabled && len(t.tunOptions.DNSAddress) == 0 {
			inet4DNSAddress, _ := t.tunOptions.Inet4DNSAddress()
			inet6DNSAddress, _ := t.tunOptions.Inet6DNSAddress()
			t.dnsHijackAddress = append(inet4DNSAddress, inet6DNSAddress...)
		}
	case adapter.StartStateStart:
		if !t.usePlatformInterface &&
			((C.IsLinux && !t.tunOptions.GSO) || (C.IsDarwin && !t.tunOptions.EXP_MultiPendingPackets)) {
			outboundManager := service.FromContext[adapter.OutboundManager](t.ctx)
			endpointManager := service.FromContext[adapter.EndpointManager](t.ctx)
			for _, outbound := range outboundManager.Outbounds() {
				if flowOutbound, isFlowOutbound := outbound.(adapter.FlowOutbound); isFlowOutbound && flowOutbound.PreMatchFlow(N.NetworkTCP, netip.Addr{}) == adapter.PreMatchFlow {
					if C.IsLinux {
						t.tunOptions.GSO = true
					} else {
						t.tunOptions.EXP_MultiPendingPackets = true
					}
					break
				}
			}
			for _, endpoint := range endpointManager.Endpoints() {
				if flowOutbound, isFlowOutbound := endpoint.(adapter.FlowOutbound); isFlowOutbound && flowOutbound.PreMatchFlow(N.NetworkTCP, netip.Addr{}) == adapter.PreMatchFlow {
					if C.IsLinux {
						t.tunOptions.GSO = true
					} else {
						t.tunOptions.EXP_MultiPendingPackets = true
					}
					break
				}
			}
		}
		if C.IsAndroid && t.platformInterface == nil {
			t.tunOptions.BuildAndroidRules(t.networkManager.PackageManager())
		}
		if t.tunOptions.Name == "" {
			t.tunOptions.Name = tun.CalculateInterfaceName("")
		}
		t.tunOptions.BridgeInterface = t.networkManager.BridgeInterfaces()
		if t.tunOptions.NetNs != "" {
			manager := service.FromContext[adapter.NetworkNamespaceManager](t.ctx)
			if manager != nil {
				t.tunOptions.NetNs = manager.ResolvePath(t.tunOptions.NetNs)
			}
		}
		var err error
		if t.enableAutoRedirect {
			if err = t.newAutoRedirect(scope); err != nil {
				return err
			}
		}
		var (
			routeAddressSet        []*netipx.IPSet
			routeExcludeAddressSet []*netipx.IPSet
		)
		if t.autoRedirect != nil || !t.usePlatformInterface {
			for _, routeRuleSet := range t.routeRuleSet {
				ipSets := routeRuleSet.ExtractIPSet()
				if len(ipSets) == 0 {
					t.logger.Warn("route_address_set: no destination IP CIDR rules found in rule-set: ", routeRuleSet.Name())
				}
				routeRuleSet.IncRef()
				scope.Add(func() error { routeRuleSet.DecRef(); return nil })
				routeAddressSet = append(routeAddressSet, ipSets...)
			}
			for _, routeExcludeRuleSet := range t.routeExcludeRuleSet {
				ipSets := routeExcludeRuleSet.ExtractIPSet()
				if len(ipSets) == 0 {
					t.logger.Warn("route_exclude_address_set: no destination IP CIDR rules found in rule-set: ", routeExcludeRuleSet.Name())
				}
				routeExcludeRuleSet.IncRef()
				scope.Add(func() error { routeExcludeRuleSet.DecRef(); return nil })
				routeExcludeAddressSet = append(routeExcludeAddressSet, ipSets...)
			}
			if t.autoRedirect != nil {
				t.storeRouteAddressSet(routeAddressSet, routeExcludeAddressSet)
				for _, routeRuleSet := range t.routeRuleSet {
					callback := routeRuleSet.RegisterCallback(t.updateRouteAddressSet)
					scope.Add(func() error {
						routeRuleSet.UnregisterCallback(callback)
						return nil
					})
				}
				for _, routeExcludeRuleSet := range t.routeExcludeRuleSet {
					callback := routeExcludeRuleSet.RegisterCallback(t.updateRouteAddressSet)
					scope.Add(func() error {
						routeExcludeRuleSet.UnregisterCallback(callback)
						return nil
					})
				}
			}
		}
		monitor := taskmonitor.New(t.logger, C.StartTimeout)
		tunOptions := t.tunOptions
		if t.autoRedirect == nil {
			for _, ipSet := range routeAddressSet {
				for _, prefix := range ipSet.Prefixes() {
					if prefix.Addr().Is4() {
						tunOptions.Inet4RouteAddress = append(tunOptions.Inet4RouteAddress, prefix)
					} else {
						tunOptions.Inet6RouteAddress = append(tunOptions.Inet6RouteAddress, prefix)
					}
				}
			}
			for _, ipSet := range routeExcludeAddressSet {
				for _, prefix := range ipSet.Prefixes() {
					if prefix.Addr().Is4() {
						tunOptions.Inet4RouteExcludeAddress = append(tunOptions.Inet4RouteExcludeAddress, prefix)
					} else {
						tunOptions.Inet6RouteExcludeAddress = append(tunOptions.Inet6RouteExcludeAddress, prefix)
					}
				}
			}
		}
		if t.usePlatformAutoRedirect {
			tunOptions.Inet4RouteAddress = nil
			tunOptions.Inet6RouteAddress = nil
			tunOptions.Inet4RouteExcludeAddress = nil
			tunOptions.Inet6RouteExcludeAddress = nil
		}
		monitor.Start("open interface")
		tunInterface, err := t.openInterface(&tunOptions, scope)
		monitor.Finish()
		t.tunOptions.Name = tunOptions.Name
		if err != nil {
			return E.Cause(err, "configure tun interface")
		}
		nativeLinux := C.IsLinux && !C.IsAndroid && !t.usePlatformInterface && tunOptions.NetNs == ""
		if nativeLinux {
			// Process rules need the new local addresses before the first TUN packet.
			if err := t.networkManager.InterfaceFinder().Update(); err != nil {
				return E.Cause(err, "refresh TUN interface addresses")
			}
			if t.runtimePhysical != nil && tunOptions.AutoRoute {
				ready := make(chan struct{})
				t.runtimePhysical.queueReady.Store(&ready)
				t.tunOptions.AutoRedirectReady = &t.runtimePhysical.queueReady
			}
		}
		t.logger.Trace("creating stack")
		t.tunIf = tunInterface
		if t.platformInterface != nil {
			err = t.platformInterface.ProcessPlatformOptions(t.platformOptions)
			if err != nil {
				return E.Cause(err, "process platform options")
			}
		}
		var includeAllNetworks bool
		if t.platformInterface != nil && t.platformInterface.UnderNetworkExtension() {
			includeAllNetworks = t.platformInterface.NetworkExtensionIncludeAllNetworks()
		}
		var memoryPressure func() tun.MemoryPressure
		oomKiller := service.FromContext[*oomkiller.Service](t.ctx)
		if oomKiller != nil {
			memoryPressure = oomKiller.MemoryPressure
		}
		multicast, supported := t.networkManager.InterfaceMonitor().(tun.MulticastInterfaceMonitor)
		forwardMulticast := nativeLinux && supported && tunOptions.AutoRoute && t.networkManager.AutoDetectInterface() && (t.stack == "" || t.stack == "go")
		tunStack, err := tun.NewStack(t.stack, tun.StackOptions{
			Context:                t.ctx,
			Tun:                    tunInterface,
			TunOptions:             t.tunOptions,
			UDPTimeout:             t.udpTimeout,
			ICMPTimeout:            C.ICMPTimeout,
			UDPMapping:             t.udpMapping,
			UDPFiltering:           t.udpFiltering,
			UDPNATMax:              t.udpNATMax,
			Handler:                t,
			Logger:                 t.logger,
			ForwarderBindInterface: C.IsDarwin,
			ForwardMulticast:       forwardMulticast,
			InterfaceFinder:        t.networkManager.InterfaceFinder(),
			IncludeAllNetworks:     includeAllNetworks,
			MemoryPressure:         memoryPressure,
		})
		if err != nil {
			return err
		}
		if forwardMulticast {
			scope.Add(multicast.RegisterMulticastInterface(tunOptions.Name))
		}
		t.stackShutdown = newStackShutdown(tunStack)
		scope.Add(t.stackShutdown.Close)
		t.tunStack = tunStack
		t.logger.Info("started at ", t.tunOptions.Name)
	case adapter.StartStatePostStart:
		monitor := taskmonitor.New(t.logger, C.StartTimeout)
		monitor.Start("starting tun stack")
		err := t.tunStack.Start()
		monitor.Finish()
		if err != nil {
			return E.Cause(err, "starting tun stack")
		}
		monitor.Start("starting tun interface")
		if starter, ok := t.tunIf.(interface{ StartContext(context.Context) error }); ok {
			err = starter.StartContext(scope.Context())
		} else {
			err = t.tunIf.Start()
		}
		monitor.Finish()
		if err != nil {
			return E.Cause(err, "starting TUN interface")
		}
		if routedPort, isRoutedPort := t.tunStack.(tun.RoutedPort); isRoutedPort && t.runtimePhysical == nil {
			t.networkManager.RegisterHostPort(routedPort)
		}
		// Route-only handovers take and release the hold on this device.
		scope.Add(t.releaseConntrackHold)
		if t.tracksForwardedFlows() {
			t.holdConntrack()
		}
		if t.autoRedirect != nil {
			scope.Add(func() error { return t.autoRedirectClose() })
			monitor.Start("initialize auto-redirect")
			err = t.autoRedirect.Start()
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "auto-redirect")
			}
		}
		if t.coldNative != nil {
			t.coldNative.nativeReceipt.Publish()
		}
	}
	return nil
}

func (t *Inbound) newAutoRedirect(scope *adapter.Scope) error {
	var err error
	if t.usePlatformAutoRedirect {
		t.autoRedirect, err = newPlatformAutoRedirect(t)
	} else {
		var routeAddressSetCallback func() ([]netip.Prefix, []netip.Prefix, error)
		if len(t.routeRuleSet) > 0 || len(t.routeExcludeRuleSet) > 0 {
			routeAddressSetCallback = func() ([]netip.Prefix, []netip.Prefix, error) {
				include, exclude := t.routeAddressSetPrefixes()
				return include, exclude, nil
			}
		}
		t.autoRedirect, err = tun.NewAutoRedirect(tun.AutoRedirectOptions{
			TunOptions:      &t.tunOptions,
			Context:         t.ctx,
			Handler:         (*autoRedirectHandler)(t),
			Logger:          t.logger,
			NetworkMonitor:  t.networkManager.NetworkMonitor(),
			InterfaceFinder: t.networkManager.InterfaceFinder(),
			TableName:       "sing-box",
			DisableNFTables: t.disableNFTables,
			RouteAddressSet: routeAddressSetCallback,
		})
	}
	if err != nil {
		return E.Cause(err, "initialize auto-redirect")
	}
	if t.autoRedirectClose == nil {
		// One device cleanup closes whichever auto-redirect a route-only
		// handover left live, and the NAT hold a handover may leave.
		scope.Add(func() error { return E.Errors(t.autoRedirectClose(), t.releaseNATHold()) })
	}
	redirect := t.autoRedirect
	var closeOnce sync.Once
	var closeErr error
	t.autoRedirectClose = func() error {
		closeOnce.Do(func() { closeErr = E.New("auto-redirect cleanup did not complete"); closeErr = redirect.Close() })
		return closeErr
	}
	return nil
}

// applyRuntimeRoutes moves the running device to source's routing policy:
// routes, rules, auto-redirect and its exclusion filter. The interface, its
// addresses and stack stay in place.
func (t *Inbound) applyRuntimeRoutes(source *Inbound, scope *adapter.Scope, transaction *RuntimeSetTransaction) error {
	closeAutoRedirect := func() error {
		// Local redirected flows survive while their NAT and redirect routes do:
		// hold them until the last flow the closing redirect server keeps ends.
		// Platform auto-redirect keeps none and resets them.
		if keeper, ok := t.autoRedirect.(interface{ KeepLocalConnections(func()) func() error }); ok {
			if releaseRoutes := keeper.KeepLocalConnections(t.unholdNAT); releaseRoutes != nil {
				if err := t.holdNAT(releaseRoutes); err != nil {
					keeper.KeepLocalConnections(nil)
					t.logger.Warn("hold auto-redirect NAT, local connections will be reset: ", err)
				}
			}
		}
		// Closing an unpublished candidate during compensation is not a
		// reset of the previously active redirect.
		if source == transaction.next[0] {
			if observer, ok := t.autoRedirect.(interface{ OnRedirectReset(func()) }); ok {
				reset := transaction.sessionsReset
				observer.OnRedirectReset(func() { reset.Store(true) })
			} else {
				// A platform redirect invalidates the entire session context.
				transaction.sessionsReset.Store(true)
			}
		}
		t.autoRedirect = nil
		if err := t.autoRedirectClose(); err != nil {
			// The failed cleanup stays device cleanup debt; compensation
			// rebuilds the previous auto-redirect on a new instance.
			scope.Add(t.autoRedirectClose)
			return err
		}
		return nil
	}
	// Established forwarded flows keep the verdict of their first packet: the
	// new auto-redirect resets those of the devices it reclassifies.
	var redirected *tun.Options
	if t.enableAutoRedirect {
		previous := t.tunOptions
		redirected = &previous
	}
	// Conntrack keeps tracking forwarded flows across the handover: the hold
	// starts before the auto-redirect it replaces closes and ends after the one
	// replacing it starts.
	if source.tracksForwardedFlows() {
		t.holdConntrack()
	}
	keep := t.autoRedirect != nil && t.keepsAutoRedirect(source)
	if t.autoRedirect != nil && !keep {
		if err := closeAutoRedirect(); err != nil {
			return err
		}
	}
	options := t.tunOptions
	options.AutoRedirectMarkMode = source.tunOptions.AutoRedirectMarkMode
	options.StrictRoute = source.tunOptions.StrictRoute
	options.IncludeInterface = source.tunOptions.IncludeInterface
	options.IncludeMACAddress = source.tunOptions.IncludeMACAddress
	options.ExcludeMACAddress = source.tunOptions.ExcludeMACAddress
	options.Inet4RouteExcludeAddress = source.tunOptions.Inet4RouteExcludeAddress
	options.Inet6RouteExcludeAddress = source.tunOptions.Inet6RouteExcludeAddress
	if err := t.tunIf.UpdateRouteOptions(options); err != nil {
		return err
	}
	t.tunOptions = options
	t.enableAutoRedirect, t.usePlatformAutoRedirect, t.disableNFTables = source.enableAutoRedirect, source.usePlatformAutoRedirect, source.disableNFTables
	if !t.enableAutoRedirect {
		return nil
	}
	t.storeRouteAddressSet(nil, nil)
	if keep {
		// Rules that fail are not current: a rejected transaction leaves the
		// previous ones, while a table that fails to assemble stops the
		// nftables owner and takes them with its socket. The previous options
		// stay, so compensation resets no device. Rules replaced before a
		// failure are current, and compensation resets the devices they
		// reclassified.
		replaced, err := t.autoRedirect.(interface{ ReplaceRules() (bool, error) }).ReplaceRules()
		if err != nil {
			if !replaced {
				t.tunOptions = *redirected
			}
			return err
		}
		if !replaced {
			if err := closeAutoRedirect(); err != nil {
				return err
			}
		}
	}
	if t.autoRedirect == nil {
		if err := t.newAutoRedirect(scope); err != nil {
			return err
		}
		if err := t.autoRedirect.Start(); err != nil {
			return err
		}
	}
	if err := t.releaseConntrackHold(); err != nil {
		t.logger.Warn("release forwarded flow tracking: ", err)
	}
	if resetter, ok := t.autoRedirect.(interface {
		ResetReclassified(*tun.Options, tun.Stack) (bool, error)
	}); ok {
		reset, err := resetter.ResetReclassified(redirected, t.tunStack)
		if reset {
			transaction.sessionsReset.Store(true)
		}
		transaction.reclassifyErr = err
	}
	return nil
}

// keepsAutoRedirect reports whether moving from t's routing policy to
// source's keeps the running auto-redirect: its redirect server and routes
// stay, and only its rules are replaced.
func (t *Inbound) keepsAutoRedirect(source *Inbound) bool {
	return t.enableAutoRedirect && source.enableAutoRedirect && !t.usePlatformAutoRedirect && !source.usePlatformAutoRedirect &&
		t.disableNFTables == source.disableNFTables && t.tunOptions.AutoRedirectMarkMode == source.tunOptions.AutoRedirectMarkMode
}

// tracksForwardedFlows reports whether t routes LAN devices without
// auto-redirect on a device that route-only changes keep, where a change to an
// nftables auto-redirect resets the devices it reclassifies by their tracked
// flows.
func (t *Inbound) tracksForwardedFlows() bool {
	return t.keepsDevice && !t.usePlatformInterface && t.tunOptions.AutoRoute && t.tunOptions.NetNs == "" && !t.enableAutoRedirect && !t.disableNFTables
}

var holdConntrackHooks = tun.HoldConntrack

// holdConntrack keeps conntrack tracking forwarded flows until
// releaseConntrackHold. The device routes without it, so a failure is only
// logged.
func (t *Inbound) holdConntrack() {
	if t.conntrackHold != nil {
		return
	}
	release, err := holdConntrackHooks("sing-box-conntrack")
	if err != nil {
		t.logger.Warn("track forwarded flows: ", err)
		return
	}
	t.conntrackHold = release
}

func (t *Inbound) releaseConntrackHold() error {
	if t.conntrackHold == nil {
		return nil
	}
	err := t.conntrackHold()
	t.conntrackHold = nil
	return err
}

var holdNATHooks = tun.HoldNATHooks

// holdNAT adds a closed redirect server that keeps local flows and the release
// of its redirect routes, taking the hold for the first one.
func (t *Inbound) holdNAT(releaseRoutes func() error) error {
	t.natHoldAccess.Lock()
	defer t.natHoldAccess.Unlock()
	if t.natHold == nil {
		release, err := holdNATHooks("sing-box-hold")
		if err != nil {
			return err
		}
		t.natHold = release
	}
	t.natHoldUsers++
	t.natHoldRoutes = append(t.natHoldRoutes, releaseRoutes)
	return nil
}

// unholdNAT runs after the last flow kept by a closed redirect server ends.
func (t *Inbound) unholdNAT() {
	t.natHoldAccess.Lock()
	defer t.natHoldAccess.Unlock()
	if t.natHold == nil {
		return // released with the device
	}
	t.natHoldUsers--
	if t.natHoldUsers == 0 {
		if err := t.releaseNATHoldLocked(); err != nil {
			t.logger.Warn("release auto-redirect NAT hold: ", err)
		}
	}
}

func (t *Inbound) releaseNATHold() error {
	t.natHoldAccess.Lock()
	defer t.natHoldAccess.Unlock()
	if t.natHold == nil {
		return nil
	}
	return t.releaseNATHoldLocked()
}

func (t *Inbound) releaseNATHoldLocked() error {
	err := t.natHold()
	for _, release := range t.natHoldRoutes {
		err = E.Errors(err, release())
	}
	t.natHold, t.natHoldUsers, t.natHoldRoutes = nil, 0, nil
	return err
}

func (t *Inbound) storeRouteAddressSet(routeAddressSet []*netipx.IPSet, routeExcludeAddressSet []*netipx.IPSet) {
	t.routeAddressSetAccess.Lock()
	t.routeAddressSet = routeAddressSet
	t.routeExcludeAddressSet = routeExcludeAddressSet
	t.routeAddressSetAccess.Unlock()
}

func (t *Inbound) updateRouteAddressSet(it adapter.RuleSet) {
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.callbacks.Acquire()
		if err != nil {
			return
		}
		defer leave()
	}
	routeAddressSet := common.FlatMap(t.routeRuleSet, adapter.RuleSet.ExtractIPSet)
	routeExcludeAddressSet := common.FlatMap(t.routeExcludeRuleSet, adapter.RuleSet.ExtractIPSet)
	t.storeRouteAddressSet(routeAddressSet, routeExcludeAddressSet)
	err := t.autoRedirect.UpdateRouteAddressSet()
	if err != nil {
		t.logger.Error("update route address set: ", err)
	}
}

func (t *Inbound) routeAddressSetPrefixes() (include []netip.Prefix, exclude []netip.Prefix) {
	t.routeAddressSetAccess.RLock()
	defer t.routeAddressSetAccess.RUnlock()
	include = common.FlatMap(t.routeAddressSet, (*netipx.IPSet).Prefixes)
	exclude = common.FlatMap(t.routeExcludeAddressSet, (*netipx.IPSet).Prefixes)
	return
}

func (t *Inbound) InterfaceUpdated(ctx context.Context) {
	if t.runtime != nil {
		if physical := t.activeRuntimePhysical(); physical != nil && physical.inbound != nil {
			physical.inbound.InterfaceUpdated(ctx)
		}
		return
	}
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.admit()
		if err != nil {
			return
		}
		defer leave()
	}
	if t.tunStack != nil {
		t.tunStack.ResetNetwork()
	}
}

func (t *Inbound) FlushSystemDNSCache() {
	if t.runtime != nil {
		if physical := t.activeRuntimePhysical(); physical != nil && physical.inbound != nil {
			physical.inbound.FlushSystemDNSCache()
		}
		return
	}
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.admit()
		if err != nil {
			return
		}
		defer leave()
	}
	linuxTUN, isLinuxTUN := t.tunIf.(tun.LinuxTUN)
	if !isLinuxTUN {
		return
	}
	serviceManager := service.FromContext[adapter.ServiceManager](t.ctx)
	if serviceManager != nil && slices.ContainsFunc(serviceManager.Services(), func(it adapter.Service) bool {
		return it.Type() == C.TypeResolved
	}) {
		return
	}
	linuxTUN.FlushDNSCache()
}

// A closed admission gate drops this packet only. The next packet on the
// same flow must be judged again, including SYN retries after publication.
var expiredTunView = func() <-chan struct{} {
	changed := make(chan struct{})
	close(changed)
	return changed
}()

func (t *Inbound) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return t.judgeFlow(network, source, destination, firstPacket, t.ctx)
}

func (t *Inbound) judgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte, waitContext context.Context) tun.FlowVerdict {
	if p := t.runtimePhysical; p != nil {
		leave, err := p.admit()
		for err != nil && waitContext != nil {
			// Wait without a callback lease. Read the current handover, not
			// the first publication of this device.
			ready := p.queueReady.Load()
			if ready == nil {
				// Publication may have opened the gate after admission failed.
				leave, err = p.admit()
				break
			}
			select {
			case <-*ready:
			case <-waitContext.Done():
				return tun.FlowVerdict{Action: tun.ActionDrop, ViewChanged: expiredTunView}
			}
			leave, err = p.admit()
		}
		if err != nil {
			return tun.FlowVerdict{Action: tun.ActionDrop, ViewChanged: expiredTunView}
		}
		defer leave()
	}
	if slices.Contains(t.dnsHijackAddress, destination.Addr()) {
		if network == uint8(header.UDPProtocolNumber) {
			return tun.FlowVerdict{Action: tun.ActionHijackDNS}
		}
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return adapter.JudgeFlow(t.router, adapter.InboundContext{Inbound: t.tag, InboundType: C.TypeTun}, network, source, destination, firstPacket)
}

func (t *Inbound) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	t.NewDNSPacketEx(t.ctx, payload, source, destination, writer)
}

// NewDNSPacketEx forwards the borrowed packet admission synchronously.
// HijackDNSPacket owns the fork before asynchronous DNS work is published.
func (t *Inbound) NewDNSPacketEx(ctx context.Context, payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.admit()
		if err != nil {
			return
		}
		defer leave()
	}
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	t.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	t.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (t *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.admit()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer leave()
	}
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(t.dnsHijackAddress, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	if metadata.Protocol == C.ProtocolDNS {
		t.logger.InfoContext(ctx, "inbound DNS connection from ", metadata.Source)
	} else {
		t.logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
		t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	}
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.admit()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer leave()
	}
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(t.dnsHijackAddress, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	if metadata.Protocol == C.ProtocolDNS {
		t.logger.InfoContext(ctx, "inbound DNS packet connection from ", metadata.Source)
	} else {
		t.logger.InfoContext(ctx, "inbound packet connection from ", metadata.Source)
		t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	}
	t.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

type autoRedirectHandler Inbound

func (t *autoRedirectHandler) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return (*Inbound)(t).judgeFlow(network, source, destination, firstPacket, nil)
}

// JudgeFlowContext lets NFQUEUE wait at admission using the reader's lifetime.
func (t *autoRedirectHandler) JudgeFlowContext(ctx context.Context, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	return (*Inbound)(t).judgeFlow(network, source, destination, firstPacket, ctx)
}

func (t *autoRedirectHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.admit()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer leave()
	}
	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = t.tag
	metadata.InboundType = C.TypeTun
	metadata.Source = source
	metadata.Destination = destination
	if slices.Contains(t.dnsHijackAddress, destination.Addr) {
		metadata.Protocol = C.ProtocolDNS
	}
	if metadata.Protocol == C.ProtocolDNS {
		t.logger.InfoContext(ctx, "inbound redirect DNS connection from ", metadata.Source)
	} else {
		t.logger.InfoContext(ctx, "inbound redirect connection from ", metadata.Source)
		t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	}
	t.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *autoRedirectHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	(*Inbound)(t).NewPacketConnectionEx(ctx, conn, source, destination, onClose)
}

func (t *autoRedirectHandler) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	(*Inbound)(t).NewDNSPacket(payload, source, destination, writer)
}

var _ tun.AutoRedirectHandler = (*autoRedirectHandler)(nil)

var _ tun.DNSPacketHandlerEx = (*Inbound)(nil)

package route

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/settings"
	"github.com/sagernet/sing-box/common/taskmonitor"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/winpowrprof"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"golang.org/x/exp/slices"
)

var _ adapter.NetworkManager = (*NetworkManager)(nil)

type NetworkManager struct {
	runtimeWIFIProvider     RuntimeWIFIProvider
	runtimeInventory        RuntimeNetworkInventory
	urlTestHistory          *urltest.HistoryStorage
	trafficStats            *trafficcontrol.Manager
	ctx                     context.Context
	logger                  logger.ContextLogger
	router                  adapter.Router
	interfaceFinder         *control.DefaultInterfaceFinder
	networkInterfaces       common.TypedValue[[]adapter.NetworkInterface]
	autoDetectInterface     bool
	defaultOptions          adapter.NetworkOptions
	autoRedirectOutputMark  uint32
	hostPort                common.TypedValue[tun.RoutedPort]
	bridgeInterfaceAccess   sync.Mutex
	bridgeInterfaces        []string
	networkMonitor          tun.NetworkUpdateMonitor
	interfaceMonitor        tun.DefaultInterfaceMonitor
	packageManager          tun.PackageManager
	powerListener           winpowrprof.EventListener
	pauseManager            pause.Manager
	platformInterface       adapter.PlatformInterface
	connectionManager       adapter.ConnectionManager
	endpoint                adapter.EndpointManager
	inbound                 adapter.InboundManager
	outbound                adapter.OutboundManager
	needWIFIState           bool
	wifiMonitorStarted      atomic.Bool
	wifiMonitor             settings.WIFIMonitor
	wifiState               adapter.WIFIState
	networkEnvironment      uint64
	environmentGateway      string
	environmentGatewayMAC   string
	wifiReadAccess          sync.Mutex
	wifiReadClosed          bool
	wifiObservedAt          time.Time
	wifiObservationEpoch    uint64
	stateAccess             sync.RWMutex
	environmentUpdateAccess sync.Mutex
	environmentUpdateTimer  *time.Timer
	interfaceRefreshAccess  sync.Mutex
	interfaceReadSeq        atomic.Uint64
	interfacePublishedSeq   uint64 // under interfaceRefreshAccess
	startedCtx              context.Context
	interfaceUpdateAccess   sync.Mutex
	interfaceUpdateCancel   context.CancelFunc
	bindInterface           common.TypedValue[*control.Interface]
	networkResetPending     bool
	resetRunAccess          sync.Mutex
	powerUpdateAccess       sync.Mutex
	powerUpdateCancel       context.CancelFunc
}

func NewNetworkManager(ctx context.Context, logger logger.ContextLogger, options option.RouteOptions, dnsOptions option.DNSOptions) (*NetworkManager, error) {
	defaultOptions, err := BuildNetworkOptions(options)
	if err != nil {
		return nil, err
	}
	nm := &NetworkManager{
		urlTestHistory:      service.PtrFromContext[urltest.HistoryStorage](ctx),
		ctx:                 ctx,
		logger:              logger,
		interfaceFinder:     control.NewDefaultInterfaceFinder(),
		autoDetectInterface: options.AutoDetectInterface,
		defaultOptions:      defaultOptions,
		pauseManager:        service.FromContext[pause.Manager](ctx),
		platformInterface:   service.FromContext[adapter.PlatformInterface](ctx),
		connectionManager:   service.FromContext[adapter.ConnectionManager](ctx),
		endpoint:            service.FromContext[adapter.EndpointManager](ctx),
		inbound:             service.FromContext[adapter.InboundManager](ctx),
		outbound:            service.FromContext[adapter.OutboundManager](ctx),
		needWIFIState:       hasRule(options.Rules, isWIFIRule) || hasDNSRule(dnsOptions.Rules, isWIFIDNSRule),
	}
	if (C.IsAndroid || C.IsIos) && !C.IsTvOS && nm.platformInterface != nil {
		nm.trafficStats = service.PtrFromContext[trafficcontrol.Manager](ctx)
	}
	usePlatformDefaultInterfaceMonitor := nm.platformInterface != nil && nm.platformInterface.UsePlatformDefaultInterfaceMonitor()
	enforceInterfaceMonitor := options.AutoDetectInterface
	if !usePlatformDefaultInterfaceMonitor {
		networkMonitor, err := tun.NewNetworkUpdateMonitor(logger)
		if !((err != nil && !enforceInterfaceMonitor) || errors.Is(err, os.ErrInvalid)) {
			if err != nil {
				return nil, E.Cause(err, "create network monitor")
			}
			nm.networkMonitor = networkMonitor
			networkMonitor.RegisterCallback(nm.postUpdateNetworkEnvironment)
			interfaceMonitor, err := tun.NewDefaultInterfaceMonitor(nm.networkMonitor, logger, tun.DefaultInterfaceMonitorOptions{
				InterfaceFinder:       nm.interfaceFinder,
				OverrideAndroidVPN:    options.OverrideAndroidVPN,
				UnderNetworkExtension: nm.platformInterface != nil && nm.platformInterface.UnderNetworkExtension(),
			})
			if err != nil {
				return nil, E.New("auto_detect_interface unsupported on current platform")
			}
			nm.interfaceMonitor = interfaceMonitor
		}
	} else {
		nm.interfaceMonitor = nm.platformInterface.CreateDefaultInterfaceMonitor(logger)
	}
	return nm, nil
}

func (r *NetworkManager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	monitor := taskmonitor.New(r.logger, C.StartTimeout)
	switch stage {
	case adapter.StartStateInitialize:
		r.router = service.FromContext[adapter.Router](r.ctx)
		scope.Add(func() error {
			r.environmentUpdateAccess.Lock()
			if r.environmentUpdateTimer != nil {
				r.environmentUpdateTimer.Stop()
			}
			r.environmentUpdateAccess.Unlock()
			return nil
		})
		if r.networkMonitor != nil {
			monitor.Start("initialize network monitor")
			err := r.networkMonitor.Start()
			monitor.Finish()
			if err != nil {
				return err
			}
			scope.Add(r.networkMonitor.Close)
		}
		if r.interfaceMonitor != nil {
			monitor.Start("initialize interface monitor")
			err := r.interfaceMonitor.Start()
			monitor.Finish()
			if err != nil {
				return err
			}
			scope.Add(r.interfaceMonitor.Close)
			if !r.autoDetectInterface && r.defaultOptions.BindInterface != "" {
				bindInterface, err := r.interfaceFinder.ByName(r.defaultOptions.BindInterface)
				if err == nil && bindInterface.Flags&net.FlagUp != 0 {
					r.bindInterface.Store(bindInterface)
				}
				bindInterfaceUpdateElement := r.interfaceFinder.RegisterInterfaceUpdateCallback(r.notifyBindInterfaceUpdate)
				scope.Add(func() error {
					r.interfaceFinder.UnregisterInterfaceUpdateCallback(bindInterfaceUpdateElement)
					return nil
				})
			} else {
				interfaceUpdateElement := r.interfaceMonitor.RegisterCallback(r.notifyInterfaceUpdate)
				scope.Add(func() error {
					r.interfaceMonitor.UnregisterCallback(interfaceUpdateElement)
					return nil
				})
			}
			if r.trafficStats != nil {
				r.interfaceUpdateAccess.Lock()
				r.updateTrafficNetworkLocked()
				r.interfaceUpdateAccess.Unlock()
			}
		}
	case adapter.StartStateStart:
		if C.IsAndroid && r.platformInterface == nil {
			monitor.Start("initialize package manager")
			packageManager, err := tun.NewPackageManager(tun.PackageManagerOptions{
				Callback: r,
				Logger:   r.logger,
			})
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "create package manager")
			}
			monitor.Start("start package manager")
			err = packageManager.Start()
			monitor.Finish()
			if err != nil {
				r.logger.Warn("initialize package manager: ", err)
			} else {
				r.packageManager = packageManager
				scope.Add(packageManager.Close)
			}
		}
	case adapter.StartStatePostStart:
		if r.needWIFIState && !(r.platformInterface != nil && r.platformInterface.UsePlatformWIFIMonitor()) {
			wifiMonitor, err := settings.NewWIFIMonitor(r.UpdateWIFIState)
			if err != nil {
				if err != os.ErrInvalid {
					r.logger.Warn(E.Cause(err, "create WIFI monitor"))
				}
				if C.IsLinux && !C.IsAndroid || C.IsWindows || C.IsDarwin && !C.IsIos {
					wifiMonitor = &runtimeSettingsWIFIReader{open: settings.NewWIFIMonitor}
				}
			}
			if wifiMonitor != nil {
				r.wifiReadAccess.Lock()
				r.wifiMonitor = wifiMonitor
				r.wifiReadAccess.Unlock()
				scope.Add(func() error {
					r.wifiReadAccess.Lock()
					r.wifiReadClosed = true
					r.wifiReadAccess.Unlock()
					return wifiMonitor.Close()
				})
			}
			if err == nil {
				err = wifiMonitor.Start()
				if err != nil {
					r.logger.Warn(E.Cause(err, "start WIFI monitor"))
				} else {
					r.wifiMonitorStarted.Store(true)
				}
			}
		}
		if r.needWIFIState {
			r.runtimeUpdateStableWIFI(scope.Context())
		}
		scope.Add(func() error {
			r.resetRunAccess.Lock()
			defer r.resetRunAccess.Unlock()
			return nil
		})
		r.interfaceUpdateAccess.Lock()
		r.startedCtx = scope.Context()
		if r.interfaceMonitor != nil {
			r.dispatchInterfaceUpdateLocked()
		}
		r.interfaceUpdateAccess.Unlock()
		if runtime.GOOS == "windows" {
			powerListener, err := winpowrprof.NewEventListener(r.notifyWindowsPowerEvent)
			if err == nil {
				r.powerListener = powerListener
			} else {
				r.logger.Warn("initialize power listener: ", err)
			}
		}
		if r.powerListener != nil {
			monitor.Start("start power listener")
			err := r.powerListener.Start()
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "start power listener")
			}
			scope.Add(r.powerListener.Close)
		}
	}
	return nil
}

func (r *NetworkManager) Initialize(ruleSets []adapter.RuleSet) {
	for _, ruleSet := range ruleSets {
		metadata := ruleSet.Metadata()
		if metadata.ContainsWIFIRule {
			r.needWIFIState = true
			break
		}
	}
}

func (r *NetworkManager) InterfaceFinder() control.InterfaceFinder {
	return r.interfaceFinder
}

func (r *NetworkManager) UpdateInterfaces() error {
	return r.UpdateInterfacesIfCurrent(nil)
}

func (r *NetworkManager) UpdateInterfacesIfCurrent(isCurrent func() bool) error {
	var superseded, published bool
	defer func() {
		if !superseded && (isCurrent == nil || isCurrent()) {
			if published && r.trafficStats != nil {
				r.interfaceUpdateAccess.Lock()
				r.updateTrafficNetworkLocked()
				r.interfaceUpdateAccess.Unlock()
			}
			r.postUpdateNetworkEnvironment()
		}
	}()
	if r.platformInterface == nil || !r.platformInterface.UsePlatformNetworkInterfaces() {
		if isCurrent != nil && !isCurrent() {
			return nil
		}
		return r.interfaceFinder.Update()
	} else {
		seq := r.interfaceReadSeq.Add(1)
		interfaces, err := r.platformInterface.NetworkInterfaces()
		if err != nil {
			return err
		}
		// Platform reads may reenter the monitor. Order the commits, not the reads:
		// e.g. an endpoint starting up can overlap a newer default network change.
		r.interfaceRefreshAccess.Lock()
		defer r.interfaceRefreshAccess.Unlock()
		superseded = seq < r.interfacePublishedSeq
		if superseded || (isCurrent != nil && !isCurrent()) {
			return nil
		}
		if C.IsDarwin {
			err = r.interfaceFinder.Update()
			if err != nil {
				return err
			}
			// NEInterface only provides name,index and type
			interfaces = common.Map(interfaces, func(it adapter.NetworkInterface) adapter.NetworkInterface {
				iif, _ := r.interfaceFinder.ByIndex(it.Index)
				if iif != nil {
					it.Interface = *iif
				}
				return it
			})
		} else {
			r.interfaceFinder.UpdateInterfaces(common.Map(interfaces, func(it adapter.NetworkInterface) control.Interface { return it.Interface }))
		}
		oldInterfaces := r.networkInterfaces.Load()
		newInterfaces := common.Filter(interfaces, func(it adapter.NetworkInterface) bool {
			return it.Flags&net.FlagUp != 0
		})
		r.networkInterfaces.Store(newInterfaces)
		r.interfacePublishedSeq = seq
		published = true
		if len(newInterfaces) > 0 && !slices.EqualFunc(oldInterfaces, newInterfaces, func(oldInterface adapter.NetworkInterface, newInterface adapter.NetworkInterface) bool {
			return oldInterface.Interface.Index == newInterface.Interface.Index &&
				oldInterface.Interface.Name == newInterface.Interface.Name &&
				oldInterface.Interface.Flags == newInterface.Interface.Flags &&
				oldInterface.Type == newInterface.Type &&
				oldInterface.Expensive == newInterface.Expensive &&
				oldInterface.Constrained == newInterface.Constrained
		}) {
			r.logger.Info("updated available networks: ", strings.Join(common.Map(newInterfaces, func(it adapter.NetworkInterface) string {
				var options []string
				options = append(options, F.ToString(it.Type))
				if it.Expensive {
					options = append(options, "expensive")
				}
				if it.Constrained {
					options = append(options, "constrained")
				}
				return F.ToString(it.Name, " (", strings.Join(options, ", "), ")")
			}), ", "))
		}
		return nil
	}
}

func (r *NetworkManager) DefaultNetworkInterface() *adapter.NetworkInterface {
	current, _ := r.defaultNetworkInterface()
	return current
}

func (r *NetworkManager) defaultNetworkInterface() (*adapter.NetworkInterface, bool) {
	var iif *control.Interface
	if !r.autoDetectInterface && r.defaultOptions.BindInterface != "" {
		iif = r.bindInterface.Load()
	} else if r.interfaceMonitor != nil {
		iif = r.interfaceMonitor.DefaultInterface()
	}
	if iif == nil {
		return nil, false
	}
	for _, it := range r.networkInterfaces.Load() {
		if it.Interface.Index == iif.Index {
			return &it, it.Interface.Name == iif.Name
		}
	}
	return &adapter.NetworkInterface{Interface: *iif}, false
}

func (r *NetworkManager) NetworkInterfaces() []adapter.NetworkInterface {
	return r.networkInterfaces.Load()
}

func (r *NetworkManager) AutoDetectInterface() bool {
	return r.autoDetectInterface
}

func (r *NetworkManager) AutoDetectInterfaceFunc() control.Func {
	if r.platformInterface != nil && r.platformInterface.UsePlatformAutoDetectInterfaceControl() {
		return func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				return r.platformInterface.AutoDetectInterfaceControl(int(fd))
			})
		}
	} else {
		if r.interfaceMonitor == nil {
			return nil
		}
		return func(network, address string, conn syscall.RawConn) error {
			remoteAddr := M.ParseSocksaddr(address).Addr
			if remoteAddr.IsValid() {
				// A dedicated group route can work with no default gateway.
				// The UDP dialer selects it after applying socket marks.
				if remoteAddr.Is4() && remoteAddr.IsMulticast() && strings.HasPrefix(network, "udp") {
					if monitor, ok := r.interfaceMonitor.(tun.MulticastInterfaceMonitor); ok && len(monitor.MulticastInterfaces()) != 0 {
						return nil
					}
				}
				iif, err := r.interfaceFinder.ByAddr(remoteAddr)
				if err == nil {
					return control.BindToInterface0(r.interfaceFinder, conn, network, address, iif.Name, iif.Index, false)
				}
			}
			defaultInterface := r.interfaceMonitor.DefaultInterface()
			if defaultInterface == nil {
				return tun.ErrNoRoute
			}
			return control.BindToInterface0(r.interfaceFinder, conn, network, address, defaultInterface.Name, defaultInterface.Index, false)
		}
	}
}

func (r *NetworkManager) ProtectFunc() control.Func {
	if r.platformInterface != nil && r.platformInterface.UsePlatformAutoDetectInterfaceControl() {
		return func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				return r.platformInterface.AutoDetectInterfaceControl(int(fd))
			})
		}
	}
	return nil
}

func (r *NetworkManager) DefaultOptions() adapter.NetworkOptions {
	return cloneNetworkOptions(r.defaultOptions)
}

func (r *NetworkManager) RegisterAutoRedirectOutputMark(mark uint32) error {
	if r.autoRedirectOutputMark > 0 {
		return E.New("only one auto-redirect can be configured")
	}
	r.autoRedirectOutputMark = mark
	return nil
}

func (r *NetworkManager) AutoRedirectOutputMark() uint32 {
	return r.autoRedirectOutputMark
}

func (r *NetworkManager) RegisterHostPort(port tun.RoutedPort) {
	if r.hostPort.Load() != nil {
		return
	}
	r.hostPort.Store(port)
}

func (r *NetworkManager) HostPort() tun.RoutedPort {
	return r.hostPort.Load()
}

func (r *NetworkManager) RegisterBridgeInterface(interfaceName string) {
	r.bridgeInterfaceAccess.Lock()
	defer r.bridgeInterfaceAccess.Unlock()
	if !slices.Contains(r.bridgeInterfaces, interfaceName) {
		r.bridgeInterfaces = append(r.bridgeInterfaces, interfaceName)
	}
}

func (r *NetworkManager) BridgeInterfaces() []string {
	r.bridgeInterfaceAccess.Lock()
	defer r.bridgeInterfaceAccess.Unlock()
	return slices.Clone(r.bridgeInterfaces)
}

func (r *NetworkManager) AutoRedirectOutputMarkFunc() control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		if r.autoRedirectOutputMark == 0 {
			return nil
		}
		return control.RoutingMark(r.autoRedirectOutputMark)(network, address, conn)
	}
}

func (r *NetworkManager) NetworkMonitor() tun.NetworkUpdateMonitor {
	return r.networkMonitor
}

func (r *NetworkManager) InterfaceMonitor() tun.DefaultInterfaceMonitor {
	return r.interfaceMonitor
}

func (r *NetworkManager) PackageManager() tun.PackageManager {
	return r.packageManager
}

func (r *NetworkManager) NeedWIFIState() bool {
	if r.runtimeWIFIProvider != nil {
		if _, need, connected := r.runtimeWIFIProvider.RuntimeWIFIState(); connected {
			return need
		}
	}
	return r.needWIFIState
}

func (r *NetworkManager) WIFIState() adapter.WIFIState {
	if r.runtimeWIFIProvider != nil {
		if state, _, connected := r.runtimeWIFIProvider.RuntimeWIFIState(); connected {
			return state
		}
	}
	return r.runtimeStableWIFIState()
}

func (r *NetworkManager) runtimeStableWIFIState() adapter.WIFIState {
	state, observedAt := r.wifiSnapshot()
	needsFreshness := C.IsDarwin || C.IsWindows || C.IsLinux && !C.IsAndroid && !state.SSIDComplete
	if !r.needWIFIState || wifiObservationFresh(observedAt, needsFreshness) {
		return state
	}
	// A newly active graph needs a first observation even with a reliable
	// event source. Location permission, iOS same-interface roams and
	// unmanaged Linux adapters can also change without an observed event.
	if !r.wifiReadAccess.TryLock() {
		return adapter.WIFIState{}
	}
	defer r.wifiReadAccess.Unlock()
	state, observedAt = r.wifiSnapshot()
	if wifiObservationFresh(observedAt, needsFreshness) {
		return state
	}
	return r.readStableWIFI(r.ctx)
}

func wifiObservationFresh(observedAt time.Time, expiring bool) bool {
	return !observedAt.IsZero() && (!expiring || time.Since(observedAt) < wifiRefreshInterval)
}

func (r *NetworkManager) wifiSnapshot() (adapter.WIFIState, time.Time) {
	r.stateAccess.RLock()
	defer r.stateAccess.RUnlock()
	return r.wifiState, r.wifiObservedAt
}

func (r *NetworkManager) clearStableWIFI() {
	r.stateAccess.Lock()
	r.wifiState, r.wifiObservedAt = adapter.WIFIState{}, time.Time{}
	r.wifiObservationEpoch++
	r.stateAccess.Unlock()
}

func (r *NetworkManager) UpdateWIFIState(ctx context.Context) {
	if r.runtimeWIFIProvider != nil && r.runtimeWIFIProvider.RuntimeUpdateWIFIState(ctx) {
		return
	}
	r.runtimeUpdateStableWIFI(ctx)
}

func (r *NetworkManager) runtimeUpdateStableWIFI(ctx context.Context) {
	if !r.needWIFIState {
		return
	}
	r.wifiReadAccess.Lock()
	defer r.wifiReadAccess.Unlock()
	r.readStableWIFI(ctx)
}

func (r *NetworkManager) readStableWIFI(ctx context.Context) adapter.WIFIState {
	if r.wifiReadClosed || ctx.Err() != nil {
		return adapter.WIFIState{}
	}
	r.stateAccess.RLock()
	epoch := r.wifiObservationEpoch
	r.stateAccess.RUnlock()
	var state adapter.WIFIState
	if r.wifiMonitor != nil {
		state = r.wifiMonitor.ReadWIFIState(ctx)
	} else if r.platformInterface != nil && r.platformInterface.UsePlatformWIFIMonitor() {
		state = r.platformInterface.ReadWIFIState(ctx)
	}
	if ctx.Err() != nil {
		return adapter.WIFIState{}
	}
	state.BSSID = adapter.NormalizeWIFIBSSID(state.BSSID)
	r.stateAccess.Lock()
	if epoch != r.wifiObservationEpoch {
		r.stateAccess.Unlock()
		return adapter.WIFIState{}
	}
	changed := !state.Equal(r.wifiState)
	r.wifiState, r.wifiObservedAt = state, time.Now()
	r.stateAccess.Unlock()
	if changed {
		r.postUpdateNetworkEnvironment()
		r.logger.Info("WIFI state changed")
	}
	return state
}

func (r *NetworkManager) ResetNetwork(ctx context.Context) {
	if r.connectionManager != nil {
		r.connectionManager.CloseAll()
	}

	for _, endpoint := range r.endpoint.Endpoints() {
		listener, isListener := endpoint.(adapter.InterfaceUpdateListener)
		if isListener {
			listener.InterfaceUpdated(ctx)
		}
	}

	r.visitActiveInbounds(func(inbounds adapter.InboundManager) {
		for _, inbound := range inbounds.Inbounds() {
			if listener, ok := inbound.(adapter.InterfaceUpdateListener); ok {
				listener.InterfaceUpdated(ctx)
			}
		}
	})

	if r.runtimeInventory != nil {
		r.runtimeInventory.VisitRuntimeNetwork(ctx, func(bound context.Context, outbound adapter.Outbound, router adapter.Router) {
			if listener, ok := outbound.(adapter.InterfaceUpdateListener); ok {
				listener.InterfaceUpdated(bound)
			}
			if router != nil {
				router.ResetNetwork()
			}
		})
		return
	}
	for _, outbound := range r.outbound.Outbounds() {
		listener, isListener := outbound.(adapter.InterfaceUpdateListener)
		if isListener {
			listener.InterfaceUpdated(ctx)
		}
	}

	r.router.ResetNetwork()
}

func (r *NetworkManager) FlushSystemDNSCache() {
	r.interfaceUpdateAccess.Lock()
	started := r.startedCtx != nil
	r.interfaceUpdateAccess.Unlock()
	if !started {
		return
	}
	r.visitActiveInbounds(func(inbounds adapter.InboundManager) {
		for _, inbound := range inbounds.Inbounds() {
			if flusher, ok := inbound.(adapter.SystemDNSCacheFlusher); ok {
				flusher.FlushSystemDNSCache()
			}
		}
	})
}

func (r *NetworkManager) visitActiveInbounds(visit func(adapter.InboundManager)) {
	if r.runtimeInventory != nil {
		r.runtimeInventory.VisitActiveInbounds(visit)
	} else {
		visit(r.inbound)
	}
}

func (r *NetworkManager) ReleaseMemory(ctx context.Context) {
	r.ResetNetwork(ctx)
	if r.runtimeInventory != nil {
		r.runtimeInventory.VisitRuntimeNetwork(ctx, func(_ context.Context, outbound adapter.Outbound, _ adapter.Router) {
			if keeper, ok := outbound.(adapter.IdleConnectionKeeper); ok {
				keeper.CloseIdleConnections()
			}
		})
		return
	}
	for _, outbound := range r.outbound.Outbounds() {
		keeper, isKeeper := outbound.(adapter.IdleConnectionKeeper)
		if isKeeper {
			keeper.CloseIdleConnections()
		}
	}
}

func (r *NetworkManager) notifyInterfaceUpdate(_ *control.Interface, flags int) {
	// DNS servers alone leave routes and connections valid; resolvers that read
	// them follow through their own callbacks. A system DNS takeover lands here
	// right after each TUN start and would otherwise drop every connection.
	if flags&tun.FlagDNSServersUpdate != 0 {
		return
	}
	r.interfaceUpdateAccess.Lock()
	defer r.interfaceUpdateAccess.Unlock()
	r.interfaceChangedLocked(flags != tun.FlagAddressFamilyAdded)
}

func (r *NetworkManager) notifyBindInterfaceUpdate(interfaces []control.Interface) {
	var bindInterface *control.Interface
	bindInterfaceIndex := slices.IndexFunc(interfaces, func(it control.Interface) bool {
		return it.Name == r.defaultOptions.BindInterface && it.Flags&net.FlagUp != 0
	})
	if bindInterfaceIndex != -1 {
		bindInterface = &interfaces[bindInterfaceIndex]
	}
	r.interfaceUpdateAccess.Lock()
	defer r.interfaceUpdateAccess.Unlock()
	if !tun.InterfaceChanged(r.bindInterface.Load(), bindInterface) {
		return
	}
	r.bindInterface.Store(bindInterface)
	r.interfaceChangedLocked(true)
}

func (r *NetworkManager) interfaceChangedLocked(resetConnections bool) {
	r.updateTrafficNetworkLocked()
	// A second address family refreshes probes and DNS without tearing down
	// fresh connections. It must not cancel a pending reset from a real loss.
	r.networkResetPending = r.networkResetPending || resetConnections
	// Invalidate before any early offline/not-started return. Only this transition
	// owner advances history; ResetNetwork has unrelated callers.
	r.urlTestHistory.AdvanceNetworkEpoch()
	if r.interfaceUpdateCancel != nil {
		r.interfaceUpdateCancel()
		r.interfaceUpdateCancel = nil
	}
	if r.startedCtx != nil {
		r.dispatchInterfaceUpdateLocked()
	}
}

func (r *NetworkManager) updateTrafficNetworkLocked() {
	if r.trafficStats == nil {
		return
	}
	// Read the committed interface under our callback lock. An older
	// notification delivered late must not restore the preceding segment.
	current, known := r.defaultNetworkInterface()
	var networkType C.InterfaceType
	if known {
		networkType = current.Type
	}
	r.trafficStats.SetNetworkType(networkType, known)
}

func (r *NetworkManager) dispatchInterfaceUpdateLocked() {
	var defaultInterface *control.Interface
	if !r.autoDetectInterface && r.defaultOptions.BindInterface != "" {
		defaultInterface = r.bindInterface.Load()
	} else {
		defaultInterface = r.interfaceMonitor.DefaultInterface()
	}
	if defaultInterface == nil {
		r.pauseManager.NetworkPause()
		r.logger.Error("missing default interface")
		return
	}
	updateContext, updateCancel := context.WithCancel(r.startedCtx)
	r.interfaceUpdateCancel = updateCancel
	go r.updateInterface(updateContext, defaultInterface, r.urlTestHistory.Epoch())
}

func (r *NetworkManager) updateInterface(ctx context.Context, defaultInterface *control.Interface, epoch *urltest.HistoryEpoch) {
	r.resetRunAccess.Lock()
	defer r.resetRunAccess.Unlock()
	if ctx.Err() != nil {
		return
	}
	var options []string
	options = append(options, F.ToString("index ", defaultInterface.Index))
	if C.IsAndroid && r.platformInterface == nil {
		var vpnStatus string
		if r.interfaceMonitor.AndroidVPNEnabled() {
			vpnStatus = "enabled"
		} else {
			vpnStatus = "disabled"
		}
		options = append(options, "vpn "+vpnStatus)
	} else if r.platformInterface != nil && r.platformInterface.UsePlatformNetworkInterfaces() {
		networkInterface := common.Find(r.networkInterfaces.Load(), func(it adapter.NetworkInterface) bool {
			return it.Interface.Index == defaultInterface.Index
		})
		// Platform metadata can lag the monitor. Prepare using the existing
		// DefaultNetworkInterface fallback, without inventing metadata.
		if networkInterface.Name != "" {
			options = append(options, F.ToString("type ", networkInterface.Type))
			if networkInterface.Expensive {
				options = append(options, "expensive")
			}
			if networkInterface.Constrained {
				options = append(options, "constrained")
			}
		}
	}
	r.logger.Info("updated default interface ", defaultInterface.Name, ", ", strings.Join(options, ", "))
	r.UpdateWIFIState(ctx)
	if ctx.Err() != nil {
		return
	}
	r.updateNetworkEnvironment()
	r.interfaceUpdateAccess.Lock()
	if ctx.Err() != nil {
		r.interfaceUpdateAccess.Unlock()
		return
	}
	// Readiness follows environment preparation. Holding the interface guard
	// through Wake prevents an old update waking a newer offline transition.
	if r.urlTestHistory != nil && !r.urlTestHistory.MarkReady(epoch) {
		r.interfaceUpdateAccess.Unlock()
		return
	}
	r.pauseManager.NetworkWake()
	resetNetwork := r.networkResetPending
	if resetNetwork {
		r.networkResetPending = false
	}
	r.interfaceUpdateAccess.Unlock()
	if resetNetwork {
		r.ResetNetwork(ctx)
	}
}

func (r *NetworkManager) notifyWindowsPowerEvent(event int) {
	switch event {
	case winpowrprof.EVENT_SUSPEND:
		r.pauseManager.DevicePause()
		r.cancelPowerUpdate()
		r.ResetNetwork(r.startedCtx)
	case winpowrprof.EVENT_RESUME:
		if !r.pauseManager.IsDevicePaused() {
			return
		}
		fallthrough
	case winpowrprof.EVENT_RESUME_AUTOMATIC:
		r.pauseManager.DeviceWake()
		updateContext, updateCancel := context.WithCancel(r.startedCtx)
		r.powerUpdateAccess.Lock()
		previousCancel := r.powerUpdateCancel
		r.powerUpdateCancel = updateCancel
		r.powerUpdateAccess.Unlock()
		if previousCancel != nil {
			previousCancel()
		}
		go func() {
			r.resetRunAccess.Lock()
			defer r.resetRunAccess.Unlock()
			if updateContext.Err() != nil {
				return
			}
			r.ResetNetwork(updateContext)
		}()
	}
}

func (r *NetworkManager) cancelPowerUpdate() {
	r.powerUpdateAccess.Lock()
	previousCancel := r.powerUpdateCancel
	r.powerUpdateCancel = nil
	r.powerUpdateAccess.Unlock()
	if previousCancel != nil {
		previousCancel()
	}
}

func (r *NetworkManager) OnPackagesUpdated(packages int, sharedUsers int) {
	r.logger.Info("updated packages list: ", packages, " packages, ", sharedUsers, " shared users")
}

func (r *NetworkManager) runtimeStableWIFIAvailable() bool {
	return r.needWIFIState && (r.wifiMonitorStarted.Load() || r.platformInterface != nil && r.platformInterface.UsePlatformWIFIMonitor())
}

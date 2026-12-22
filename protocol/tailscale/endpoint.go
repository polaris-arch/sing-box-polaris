//go:build with_tailscale

package tailscale

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tailscale/tailssh"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	tailscaleroot "github.com/sagernet/tailscale"
	_ "github.com/sagernet/tailscale/feature/relayserver"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/ipn/ipnlocal"
	tsDNS "github.com/sagernet/tailscale/net/dns"
	nDNSResolver "github.com/sagernet/tailscale/net/dns/resolver"
	"github.com/sagernet/tailscale/net/tsaddr"
	tsTUN "github.com/sagernet/tailscale/net/tstun"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/version"
	"github.com/sagernet/tailscale/wgengine"
	"github.com/sagernet/tailscale/wgengine/router"
	"github.com/sagernet/tailscale/wgengine/wgcfg"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.Referrer                    = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

func init() {
	version.SetVersion(strings.TrimSpace(tailscaleroot.VersionDotTxt) + "-0-(sing-box " + C.Version + ")")
}

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.TailscaleEndpointOptions](registry, C.TypeTailscale, NewEndpoint)
}

type Endpoint struct {
	runtime         *runtimeEndpointState
	runtimePhysical *runtimeEndpointPhysical
	endpoint.Adapter
	ctx                    context.Context
	router                 adapter.Router
	logger                 logger.ContextLogger
	queryOptions           adapter.DNSQueryOptions
	dnsRouter              adapter.DNSRouter
	network                adapter.NetworkManager
	platformInterface      adapter.PlatformInterface
	detour                 string
	binding                systemBinding
	stateStore             *guardedStateStore
	directory              *directoryOwner
	directoryStartMu       sync.Mutex
	preparedDirectoryCheck func() error
	server                 *tsnet.Server
	stack                  *tun.Go
	returnAccess           sync.Mutex
	returnPath             tun.Return
	wgEngine               wgengine.ExportedUserspaceEngine
	onReconfigHook         wgengine.ReconfigListener
	reconfigAccess         sync.Mutex
	sshReconfigHook        wgengine.ReconfigListener

	cfg       *wgcfg.Config
	routerCfg *router.Config
	dnsCfg    *tsDNS.Config
	domains   atomic.Pointer[tailnetDomains]

	acceptRoutes               bool
	exitNode                   string
	exitNodeAllowLANAccess     bool
	advertiseRoutes            []netip.Prefix
	advertiseExitNode          bool
	advertiseTags              []string
	relayServerPort            *uint16
	relayServerStaticEndpoints []netip.AddrPort

	sshServerInstance *tailssh.Server
	sshServerOptions  *option.TailscaleSSHServerOptions
	taildrop          *taildropManager
	localBackend      atomic.Pointer[ipnlocal.LocalBackend]
	onDemand          bool
	suspendAccess     sync.Mutex
	idleRequested     atomic.Bool
	suspendPending    atomic.Bool
	resumeDone        chan struct{}
	resumePending     atomic.Bool
	suspended         atomic.Bool

	systemInterface     bool
	systemInterfaceName string
	systemInterfaceMTU  uint32
	keyAuth             bool
	started             atomic.Bool
	systemDialer        *dialer.DefaultDialer
	systemExitRoute     *scopedExitRoute
}

type scopedExitRoute struct {
	set    func(bool, bool) error
	closed <-chan struct{}
	result func() error
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
	for _, route := range options.AdvertiseRoutes {
		if !route.IsValid() || route != route.Masked() {
			return nil, E.New("invalid prefix in `advertise_routes`: ", route)
		}
		if route.Bits() == 0 {
			return nil, E.New("`advertise_routes` cannot be default, use `advertise_exit_node` instead")
		}
	}
	physical, _ := ctx.Value(runtimePhysicalEndpointKey{}).(*runtimeEndpointPhysical)
	if adapter.IsRuntimePreparation(ctx) && physical == nil {
		endpoint := &Endpoint{Adapter: endpoint.NewAdapter(C.TypeTailscale, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil), ctx: ctx, router: router, logger: logger, detour: options.Detour, onDemand: options.OnDemand, systemInterface: options.SystemInterface, systemInterfaceName: options.SystemInterfaceName, systemInterfaceMTU: options.SystemInterfaceMTU}
		if err := endpoint.initializeRuntime(options); err != nil {
			return nil, err
		}
		return endpoint, nil
	}

	stateDirectory := options.StateDirectory
	if stateDirectory == "" {
		stateDirectory = "tailscale"
	}
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	hostname := options.Hostname
	if hostname == "" && platformInterface != nil {
		hostname = platformInterface.TailscaleHostname()
	}
	if hostname == "" {
		osHostname, _ := os.Hostname()
		osHostname = strings.TrimSpace(osHostname)
		hostname = osHostname
	}
	if hostname == "" {
		hostname = "sing-box"
	}
	stateDirectory = expandedDirectoryBasePath(ctx, stateDirectory)
	stateDirectory, _ = filepath.Abs(stateDirectory)
	if options.SSHServer != nil && options.SSHServer.Enabled {
		err := adapter.CheckSecurityFeature(ctx, "Tailscale `ssh_server`")
		if err != nil {
			return nil, err
		}
	}
	if options.AdvertiseExitNode && options.ExitNode != "" {
		return nil, E.New("cannot advertise an exit node and use an exit node at the same time.")
	}
	var outboundDialer N.Dialer
	var dialerQueryOptions adapter.DNSQueryOptions
	var dnsRouter adapter.DNSRouter
	var err error
	if physical != nil {
		outboundDialer = &runtimeEndpointDialer{physical: physical}
	} else {
		outboundDialer, err = dialer.NewWithOptions(dialer.Options{Context: ctx, Options: options.DialerOptions, RemoteIsDomain: true, ResolverOnDetour: true, NewDialer: true})
		if err != nil {
			return nil, err
		}
		dialerQueryOptions = outboundDialer.(dialer.ResolveDialer).QueryOptions()
		dnsRouter = service.FromContext[adapter.DNSRouter](ctx)
	}
	taildropDirectory := options.TaildropDirectory
	if taildropDirectory == "" {
		taildropDirectory = "Taildrop"
	}
	taildropDirectory = expandedDirectoryBasePath(ctx, taildropDirectory)
	taildropDirectory, _ = filepath.Abs(taildropDirectory)
	if physical != nil && physical.nativeWriter != nil &&
		(physical.nativeWriter.State != stateDirectory || physical.nativeWriter.Taildrop != taildropDirectory) {
		return nil, E.New("Tailscale writer paths changed after original native admission")
	}
	// Only the trusted original native owner can supply this whole-config plan.
	// Filesystem selection is atomic under the directory protocol, before any
	// SDK store/server/taildrop handle can capture a path.
	var initialLease *directoryLease
	binding, err := beginPreparedDirectoryBinding(ctx, tag, stateDirectory, taildropDirectory)
	if err != nil {
		return nil, err
	}
	bindingSuccess := false
	if binding != nil {
		defer func() { binding.finish(bindingSuccess) }()
		if err := binding.entry.validate(); err != nil {
			return nil, err
		}
		stateDirectory, taildropDirectory = binding.entry.state, binding.entry.taildrop
	}
	tailscaleEndpoint := &Endpoint{
		runtimePhysical:   physical,
		Adapter:           endpoint.NewAdapter(C.TypeTailscale, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, nil),
		ctx:               ctx,
		router:            router,
		logger:            logger,
		dnsRouter:         dnsRouter,
		queryOptions:      dialerQueryOptions,
		network:           service.FromContext[adapter.NetworkManager](ctx),
		platformInterface: platformInterface,
		detour:            options.Detour,
		server: &tsnet.Server{
			Dir:      stateDirectory,
			Hostname: hostname,
			Logf: func(format string, args ...any) {
				logger.Trace(fmt.Sprintf(format, args...))
			},
			UserLogf: func(format string, args ...any) {
				logger.Debug(fmt.Sprintf(format, args...))
			},
			Ephemeral:     options.Ephemeral,
			AuthKey:       options.AuthKey,
			ControlURL:    options.ControlURL,
			Port:          options.ListenPort,
			AdvertiseTags: options.AdvertiseTags,
			Dialer:        &endpointDialer{Dialer: outboundDialer, logger: logger},
			LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
				if physical != nil {
					b, owned, release, err := physical.bindingContext(ctx, false)
					if err != nil {
						return nil, err
					}
					defer release()
					return b.dns.Lookup(owned, host, b.query)
				}
				return dnsRouter.Lookup(ctx, host, dialerQueryOptions)
			},
			DNS: &dnsConfigurtor{},
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					ForceAttemptHTTP2: true,
					DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
						return outboundDialer.DialContext(ctx, network, M.ParseSocksaddr(address))
					},
					TLSClientConfig: &tls.Config{
						RootCAs: adapter.RootPoolFromContext(ctx),
						Time:    ntp.TimeFuncFromContext(ctx),
					},
				},
			},
		},
		acceptRoutes:               options.AcceptRoutes,
		exitNode:                   options.ExitNode,
		exitNodeAllowLANAccess:     options.ExitNodeAllowLANAccess,
		advertiseRoutes:            options.AdvertiseRoutes,
		advertiseExitNode:          options.AdvertiseExitNode,
		advertiseTags:              options.AdvertiseTags,
		relayServerPort:            options.RelayServerPort,
		relayServerStaticEndpoints: options.RelayServerStaticEndpoints,
		sshServerOptions:           options.SSHServer,
		taildrop:                   newTaildropManager(ctx, logger, tag, taildropDirectory, platformInterface),
		systemInterface:            options.SystemInterface,
		systemInterfaceName:        options.SystemInterfaceName,
		systemInterfaceMTU:         options.SystemInterfaceMTU,
		keyAuth:                    options.AuthKey != "",
		onDemand:                   options.OnDemand,
	}
	if binding != nil {
		tailscaleEndpoint.directory = binding.entry.owner
		tailscaleEndpoint.preparedDirectoryCheck = binding.entry.validate
	} else {
		tailscaleEndpoint.directory = newDirectoryOwner(ctx, tag, stateDirectory)
	}
	if physical != nil {
		physical.observe(tailscaleEndpoint, tailscaleEndpoint.directory, nil)
		tailscaleEndpoint.server.HTTPClient = &http.Client{Transport: &runtimeHTTPDispatcher{physical: physical}}
		tailscaleEndpoint.server.AcquireHTTPClient = physical.acquireHTTPClient
	}
	if mapping := adapter.TailscaleDirectoryMappingFromContext(ctx); mapping != nil && binding == nil {
		physicalState, physicalTaildrop, allowed := mapping.Resolve(stateDirectory, taildropDirectory)
		if !allowed {
			return nil, E.New("managed directory mapping lost authority")
		}
		actual, lease, leaseErr := acquireMappedDirectory(stateDirectory, physicalState)
		if leaseErr != nil {
			return nil, leaseErr
		}
		initialLease = lease
		if actual == physicalState {
			taildropDirectory = physicalTaildrop
		}
		stateDirectory = actual
	}
	tailscaleEndpoint.server.Dir = stateDirectory
	tailscaleEndpoint.taildrop.directory = taildropDirectory
	tailscaleEndpoint.directory.mu.Lock()
	tailscaleEndpoint.directory.node.StateDirectory = stateDirectory
	tailscaleEndpoint.directory.mu.Unlock()
	if initialLease != nil {
		d := tailscaleEndpoint.directory
		d.leaseOnce.Do(func() {
			d.lease, d.admitted = initialLease, true
			d.node.DirectoryIdentity, d.node.Incarnation, d.node.DirectoryEpoch = initialLease.Identity, initialLease.Incarnation, initialLease.Epoch
		})
	}
	tailscaleEndpoint.server.DirectoryScope = tailscaleEndpoint.directory.scope
	tailscaleEndpoint.taildrop.directoryReady = tailscaleEndpoint.directory.ready
	if options.SSHServer != nil && options.SSHServer.Enabled {
		// Arbitrary shell/SFTP subprocess IO is not a bounded directory
		// capability. Preserve SSH behavior but never certify this directory.
		tailscaleEndpoint.directory.node.Failure = "SSH filesystem capability is not retirement-scoped"
	}
	if err := tailscaleEndpoint.finishDirectoryConstruction(ctx, tag, stateDirectory, binding); err != nil {
		return nil, err
	}
	bindingSuccess = true
	return tailscaleEndpoint, nil
}

func (t *Endpoint) References() ([]string, []string) {
	if t.detour == "" {
		return nil, nil
	}
	return []string{t.detour}, nil
}

func (t *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if t.runtime != nil {
		return t.PrepareRuntime(stage, scope)
	}
	t.directoryStartMu.Lock()
	defer t.directoryStartMu.Unlock()
	// A permanently sealed Store cannot re-enter Start, including before the
	// directory owner was initialized. Reject it before acquiring any lease.
	if t.stateStore != nil && t.stateStore.isSealed() {
		return os.ErrClosed
	}
	release, directoryErr := t.directory.scope.Begin()
	if directoryErr != nil {
		return directoryErr
	}
	defer release()
	if t.preparedDirectoryCheck != nil {
		if err := t.preparedDirectoryCheck(); err != nil {
			return err
		}
	}
	if err := t.directory.acquire(); err != nil {
		return err
	}
	if t.stateStore != nil && t.stateStore.isSealed() {
		return os.ErrClosed
	}
	switch stage {
	case adapter.StartStateInitialize:
		t.server.NetstackMemoryPressure = oomkiller.MemoryPressure(t.ctx)
		mkdirErr := filemanager.MkdirAll(t.ctx, t.server.Dir, 0o700)
		if mkdirErr != nil {
			return E.Cause(mkdirErr, "create state directory")
		}
		if !version.IsAppleTV() {
			if t.directory.managedPaths {
				mkdirErr = t.prepareTaildropDirectory()
			} else {
				mkdirErr = filemanager.MkdirAll(t.ctx, t.taildrop.directory, 0o700)
			}
			if mkdirErr != nil {
				return E.Cause(mkdirErr, "create taildrop directory")
			}
		}
		t.server.PeerDNSQueryHandler = (*peerDNSQueryHandler)(t)
	case adapter.StartStateStart:
		return t.start(scope)
	case adapter.StartStatePostStart:
		return t.postStart(scope)
	}
	return nil
}

func (t *Endpoint) start(scope *adapter.Scope) error {
	binding, err := newSystemBinding(t.ctx, t.logger)
	if err != nil {
		return err
	}
	t.binding = binding
	t.server.ControlFunc = binding.control
	t.server.ListenPacketFunc = binding.listenPacket
	t.server.DefaultRouteFunc = binding.defaultRoute
	t.server.InterfacesFunc = binding.interfaces
	if t.runtimePhysical != nil {
		t.server.PacketListenerHook = t.runtimePhysical.packetListener
	}
	if t.systemInterface {
		mtu := t.systemInterfaceMTU
		if mtu == 0 {
			mtu = uint32(tsTUN.DefaultTUNMTU())
		}
		t.systemInterfaceMTU = mtu
		tunName := t.systemInterfaceName
		if tunName == "" {
			tunName = tun.CalculateInterfaceName("tailscale")
		}
		tunOptions := tun.Options{
			Name:                      tunName,
			MTU:                       mtu,
			GSO:                       true,
			InterfaceScope:            true,
			InterfaceMonitor:          t.network.InterfaceMonitor(),
			InterfaceFinder:           t.network.InterfaceFinder(),
			Logger:                    t.logger,
			EXP_ExternalConfiguration: true,
		}
		systemTun, err := tun.New(tunOptions)
		if err != nil {
			return err
		}
		scope.Add(systemTun.Close)
		err = systemTun.Start()
		if err != nil {
			return err
		}
		t.systemExitRoute, err = newSystemExitRoute(scope, systemTun)
		if err != nil {
			return E.Cause(err, "initialize scoped Tailscale exit routes")
		}
		wgTunDevice, err := newTunDeviceAdapter(systemTun, int(mtu), t.logger)
		if err != nil {
			return err
		}
		systemDialer, err := dialer.NewDefault(t.ctx, option.DialerOptions{
			BindInterface: tunName,
		})
		if err != nil {
			return err
		}
		t.systemDialer = systemDialer
		t.server.Tun = wgTunDevice
	}
	return nil
}

func (t *Endpoint) postStart(scope *adapter.Scope) error {
	err := t.server.Start()
	if err != nil {
		t.directory.scope.Fail(err)
		return err
	}
	t.directory.mu.Lock()
	t.directory.serverStarted = true
	t.directory.mu.Unlock()
	// This bounded coordinator seals all directory IO and retains the original
	// shutdown worker after timeout. Construction cleanup also calls it.
	scope.Add(t.closeDirectory)
	unwatch := t.binding.watch(t.server.Sys().NetMon.Get())
	scope.Add(func() error {
		unwatch()
		return nil
	})
	localBackend := t.server.ExportLocalBackend()
	t.localBackend.Store(localBackend)
	scope.Add(func() error {
		t.localBackend.Store(nil)
		return nil
	})
	scope.Add(func() error {
		t.taildrop.seal()
		return nil
	})
	if !version.IsAppleTV() {
		registerTaildropEndpoint(localBackend, t)
		scope.Add(func() error {
			unregisterTaildropEndpoint(localBackend)
			return nil
		})
		if t.runtimePhysical != nil {
			if err := t.runtimePhysical.launch(t.taildrop.start); err != nil {
				return err
			}
		} else {
			go t.taildrop.start()
		}
	}
	wgEngine := localBackend.ExportEngine().(wgengine.ExportedUserspaceEngine)
	wgEngine.SetOnReconfigListener(t.onReconfig)
	t.wgEngine = wgEngine

	t.stack = t.server.ExportNetstack().ExportIPStack()

	sshEnabled := t.sshServerOptions != nil && t.sshServerOptions.Enabled
	if sshEnabled {
		degraded, fatal := tailssh.CheckServerSupport(t.platformInterface)
		if fatal != nil {
			t.logger.Warn(E.Cause(fatal, "SSH server unavailable"))
			sshEnabled = false
		} else if degraded != "" {
			t.logger.Warn("SSH server degraded: ", degraded)
		}
	}
	err = t.editPrefs(sshEnabled)
	if err != nil {
		return err
	}
	if sshEnabled {
		sshServer, err := tailssh.New(t.ctx, t.server, t.platformInterface, t.sshServerOptions, t.logger)
		if err != nil {
			return E.Cause(err, "create SSH server")
		}
		err = sshServer.Start()
		if err != nil {
			return E.Cause(err, "start SSH server")
		}
		scope.Add(sshServer.Close)
		t.sshReconfigHook = sshServer.OnReconfig
		t.sshServerInstance = sshServer
	}
	if t.runtimePhysical != nil {
		if err := t.runtimePhysical.launch(func() { t.watchState(scope.Context()) }); err != nil {
			return err
		}
	} else {
		go t.watchState(scope.Context())
	}
	t.started.Store(true)
	scope.Add(func() error {
		t.started.Store(false)
		return nil
	})
	return nil
}

func (t *Endpoint) watchState(ctx context.Context) {
	localBackend := t.server.ExportLocalBackend()
	var reportedAuthURL string
	exitNodePending := t.exitNode != ""
	running := false
	tryApplyExitNode := func() {
		err := t.applyExitNode()
		if err != nil {
			t.logger.Error("set exit node: ", err)
		} else {
			exitNodePending = false
		}
	}
	for {
		var busError string
		localBackend.WatchNotifications(ctx, ipn.NotifyInitialState|ipn.NotifyPeerPatches, nil, func(roNotify *ipn.Notify) (keepGoing bool) {
			if roNotify.ErrMessage != nil {
				busError = *roNotify.ErrMessage
				return false
			}
			if running && exitNodePending && len(roNotify.PeersChanged) > 0 {
				tryApplyExitNode()
			}
			if roNotify.State == nil && roNotify.BrowseToURL == nil {
				return true
			}
			status := localBackend.StatusWithoutPeers()
			running = status.BackendState == ipn.Running.String()
			if status.AuthURL != reportedAuthURL {
				reportedAuthURL = status.AuthURL
				if reportedAuthURL != "" {
					t.logger.Info("Waiting for authentication: ", reportedAuthURL)
					if t.platformInterface != nil && t.platformInterface.UsePlatformNotification() {
						err := t.platformInterface.SendNotification(&adapter.Notification{
							Identifier: "tailscale-authentication",
							TypeName:   "Tailscale Authentication Notifications",
							TypeID:     10,
							Title:      "Tailscale Authentication",
							Body:       F.ToString("Tailscale outbound[", t.Tag(), "] is waiting for authentication."),
							OpenURL:    reportedAuthURL,
						})
						if err != nil {
							t.logger.Error("send authentication notification: ", err)
						}
					}
				}
			}
			switch status.BackendState {
			case ipn.NoState.String(), ipn.NeedsLogin.String():
				if t.exitNode != "" {
					exitNodePending = true
				}
			case ipn.Running.String():
				if exitNodePending {
					tryApplyExitNode()
				}
				t.suspendIfRequested()
			}
			return true
		})
		if ctx.Err() != nil {
			return
		}
		if busError != "" {
			t.logger.Warn("restarting state watcher: ", busError)
		} else {
			t.logger.Warn("state watcher stopped unexpectedly, restarting")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (t *Endpoint) editPrefs(sshEnabled bool) error {
	t.suspendAccess.Lock()
	defer t.suspendAccess.Unlock()
	perfs := &ipn.MaskedPrefs{
		RouteAll:                      t.acceptRoutes,
		AdvertiseRoutes:               t.routesToAdvertise(t.advertiseRoutes),
		RunSSH:                        sshEnabled,
		RouteAllSet:                   true,
		ExitNodeIPSet:                 true,
		AdvertiseRoutesSet:            true,
		RunSSHSet:                     true,
		RelayServerPortSet:            true,
		RelayServerStaticEndpointsSet: true,
	}
	if t.relayServerPort != nil {
		perfs.RelayServerPort = t.relayServerPort
	}
	if len(t.relayServerStaticEndpoints) > 0 {
		perfs.RelayServerStaticEndpoints = t.relayServerStaticEndpoints
	}
	_, err := t.server.ExportLocalBackend().EditPrefs(perfs)
	if err != nil {
		return E.Cause(err, "update prefs")
	}
	return nil
}

func (t *Endpoint) routesToAdvertise(subnets []netip.Prefix) []netip.Prefix {
	if t.advertiseExitNode {
		return slices.Concat(subnets, tsaddr.ExitRoutes())
	}
	return subnets
}

// Update only the changed route preferences. The bootstrap values are also used on login.
func (t *Endpoint) setRoutePrefs(options option.TailscaleEndpointOptions, acceptChanged, advertiseChanged bool) error {
	t.suspendAccess.Lock()
	defer t.suspendAccess.Unlock()
	backend := t.localBackend.Load()
	if backend == nil {
		return E.New("Tailscale is not ready yet")
	}
	edit := &ipn.MaskedPrefs{
		RouteAll:           options.AcceptRoutes,
		RouteAllSet:        acceptChanged,
		AdvertiseRoutesSet: advertiseChanged,
	}
	if advertiseChanged {
		edit.AdvertiseRoutes = t.routesToAdvertise(options.AdvertiseRoutes)
	}
	if _, err := backend.EditPrefs(edit); err != nil {
		return E.Cause(err, "update Tailscale route preferences")
	}
	prefs := backend.Prefs()
	if acceptChanged && prefs.RouteAll() != options.AcceptRoutes {
		return E.New("Tailscale accepted routes preference was not applied")
	}
	if advertiseChanged && !slices.Equal(prefs.AdvertiseRoutes().AsSlice(), edit.AdvertiseRoutes) {
		return E.New("Tailscale advertised routes preference was not applied")
	}
	if acceptChanged {
		t.acceptRoutes = options.AcceptRoutes
	}
	if advertiseChanged {
		t.advertiseRoutes = options.AdvertiseRoutes
	}
	return nil
}

func (t *Endpoint) applyExitNode() error {
	status, err := common.Must1(t.server.LocalClient()).Status(t.ctx)
	if err != nil {
		return err
	}
	perfs := &ipn.MaskedPrefs{
		ExitNodeAllowLANAccess:    t.exitNodeAllowLANAccess,
		ExitNodeIPSet:             true,
		ExitNodeAllowLANAccessSet: true,
	}
	err = perfs.SetExitNodeIP(t.exitNode, status)
	if err != nil {
		return err
	}
	_, err = t.server.ExportLocalBackend().EditPrefs(perfs)
	return err
}

// SetScopedExitRoute controls only the native routes of this physical endpoint.
// The graph lease keeps the endpoint alive while publishing or removing them.
func (t *Endpoint) SetScopedExitRoute(ctx context.Context, enabled, ipv6 bool) error {
	if t.runtime != nil {
		child, owned, leave, err := t.runtimeBoundChild(ctx)
		if err != nil {
			return err
		}
		defer leave()
		return child.SetScopedExitRoute(owned, enabled, ipv6)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.systemExitRoute == nil {
		if !enabled {
			return nil
		}
		return E.New("scoped Tailscale exit routes require a supported system interface")
	}
	return t.systemExitRoute.set(enabled, ipv6)
}

// ScopedExitRouteRetirement identifies this physical route owner without
// retaining a graph lease. The result may be read after the channel closes.
func (t *Endpoint) ScopedExitRouteRetirement(ctx context.Context) (<-chan struct{}, func() error, error) {
	if t.runtime != nil {
		child, owned, leave, err := t.runtimeBoundChild(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer leave()
		return child.ScopedExitRouteRetirement(owned)
	}
	owner := t.systemExitRoute
	if owner == nil {
		return nil, nil, E.New("scoped Tailscale exit routes require a supported system interface")
	}
	return owner.closed, owner.result, nil
}

func (t *Endpoint) SetTailscaleExitNode(ctx context.Context, stableID string) error {
	if t.runtime != nil {
		child, ctx, leave, err := t.runtimeOperation(ctx)
		if err != nil {
			return err
		}
		defer leave()
		return child.SetTailscaleExitNode(ctx, stableID)
	}

	if !t.started.Load() {
		return E.New("Tailscale is not ready yet")
	}
	if t.advertiseExitNode && stableID != "" {
		return E.New("cannot advertise an exit node and use an exit node at the same time")
	}
	perfs := &ipn.MaskedPrefs{
		ExitNodeID:                tailcfg.StableNodeID(stableID),
		ExitNodeAllowLANAccess:    t.exitNodeAllowLANAccess,
		ExitNodeIDSet:             true,
		ExitNodeIPSet:             true,
		ExitNodeAllowLANAccessSet: true,
	}
	if stableID != "" {
		status, err := common.Must1(t.server.LocalClient()).Status(ctx)
		if err != nil {
			return E.Cause(err, "get tailscale status")
		}
		found := false
		for _, peer := range status.Peer {
			if peer.ID != tailcfg.StableNodeID(stableID) {
				continue
			}
			if !peer.ExitNodeOption {
				return E.New("peer does not offer exit node: ", stableID)
			}
			found = true
			break
		}
		if !found {
			return E.New("peer not found: ", stableID)
		}
	}
	_, err := t.server.ExportLocalBackend().EditPrefs(perfs)
	if err != nil {
		return E.Cause(err, "update prefs")
	}
	return nil
}

func (t *Endpoint) Logout(ctx context.Context) error {
	if t.runtime != nil {
		child, ctx, leave, err := t.runtimeOperation(ctx)
		if err != nil {
			return err
		}
		defer leave()
		return child.Logout(ctx)
	}

	if !t.started.Load() {
		return E.New("Tailscale is not ready yet")
	}
	err := common.Must1(t.server.LocalClient()).Logout(ctx)
	if err != nil {
		return E.Cause(err, "tailscale logout")
	}
	// LocalBackend.Logout deletes the profile and restarts the backend with
	// empty preferences, and only tsnet.Server.Start performs the login
	// bootstrap, so redo it here to obtain a new auth URL.
	localBackend := t.server.ExportLocalBackend()
	prefs := ipn.NewPrefs()
	prefs.Hostname = t.server.Hostname
	prefs.WantRunning = true
	prefs.ControlURL = t.server.ControlURL
	prefs.AdvertiseTags = t.server.AdvertiseTags
	err = localBackend.Start(ipn.Options{UpdatePrefs: prefs})
	if err != nil {
		return E.Cause(err, "restart backend")
	}
	err = t.editPrefs(t.sshServerInstance != nil)
	if err != nil {
		return err
	}
	err = localBackend.StartLoginInteractive(ctx)
	if err != nil {
		return E.Cause(err, "start interactive login")
	}
	return nil
}

func (t *Endpoint) Reauthenticate(ctx context.Context) error {
	if t.runtime != nil {
		child, owned, leave, err := t.runtimeOperation(ctx)
		if err != nil {
			return err
		}
		defer leave()
		return child.Reauthenticate(owned)
	}
	if !t.started.Load() {
		return E.New("Tailscale is not ready yet")
	}
	err := t.WithDirectoryAccess(func() error {
		return t.server.ExportLocalBackend().StartLoginInteractive(ctx)
	})
	if err != nil {
		return E.Cause(err, "start interactive login")
	}
	return nil
}

func (t *Endpoint) MultiplexEnabled() bool {
	return true
}

func (t *Endpoint) InterfaceUpdated(ctx context.Context) {
	if t.runtime != nil {
		child, leave, err := t.runtimeChild(true)
		if err != nil {
			return
		}
		defer leave()
		child.InterfaceUpdated(ctx)
		return
	}

	if !t.started.Load() {
		return
	}
	netMon, loaded := t.server.Sys().NetMon.GetOK()
	if loaded && netMon != nil {
		netMon.InjectEvent()
	}
}

func (t *Endpoint) OnDemand() bool {
	return t.onDemand
}

func (t *Endpoint) SetKeepIdleConnections(keep bool) {
	if t.runtime != nil {
		child, leave, err := t.runtimeChild(true)
		if err != nil {
			return
		}
		defer leave()
		// Reference reconciliation must finish its native effect before observer
		// Pause permits another logical binding to publish on this physical owner.
		if keep {
			child.idleRequested.Store(false)
			if err = child.resume(child.ctx); err != nil {
				child.logger.Error(E.Cause(err, "resume"))
			}
		} else {
			child.SetKeepIdleConnections(false)
		}
		child.waitRuntimeResumeCompletion()
		return
	}

	wasIdleRequested := t.idleRequested.Swap(!keep)
	if !keep {
		t.suspendAccess.Lock()
		if t.resumeDone == nil {
			t.suspendLocked()
		} else if !wasIdleRequested {
			t.suspendPending.Store(true)
		}
		t.suspendAccess.Unlock()
		return
	}
	t.requestResume()
}

// Even a canceled resume caller can leave awaitRunning reverting native prefs.
// Join that actual completion without holding the state or physical owner locks.
func (t *Endpoint) waitRuntimeResumeCompletion() {
	t.suspendAccess.Lock()
	done := t.resumeDone
	t.suspendAccess.Unlock()
	if done != nil {
		<-done
	}
}

func (t *Endpoint) requestResume() {
	if !t.suspended.Load() || !t.resumePending.CompareAndSwap(false, true) {
		return
	}
	worker := func() {
		defer t.resumePending.Store(false)
		err := t.resume(t.ctx)
		if err != nil {
			t.logger.Error(E.Cause(err, "resume"))
		}
	}
	if t.runtimePhysical != nil {
		if err := t.runtimePhysical.launch(worker); err != nil {
			t.resumePending.Store(false)
		}
	} else {
		go worker()
	}
}

func (t *Endpoint) suspendIfRequested() {
	if !t.suspendPending.Load() {
		return
	}
	t.suspendAccess.Lock()
	if t.suspendPending.Load() && t.idleRequested.Load() {
		t.suspendLocked()
	}
	t.suspendAccess.Unlock()
}

func (t *Endpoint) suspendLocked() {
	if t.suspended.Load() || t.resumeDone != nil {
		return
	}
	localBackend := t.localBackend.Load()
	if localBackend == nil || localBackend.State() != ipn.Running {
		t.suspendPending.Store(true)
		return
	}
	t.suspendPending.Store(false)
	_, err := localBackend.EditPrefs(&ipn.MaskedPrefs{
		WantRunning:    false,
		WantRunningSet: true,
	})
	if err != nil {
		t.logger.Error(E.Cause(err, "suspend"))
		return
	}
	t.suspended.Store(true)
}

func (t *Endpoint) resume(ctx context.Context) error {
	if !t.suspended.Load() {
		return nil
	}
	t.suspendAccess.Lock()
	if !t.suspended.Load() {
		t.suspendAccess.Unlock()
		return nil
	}
	resumeDone := t.resumeDone
	if resumeDone == nil {
		localBackend := t.localBackend.Load()
		if localBackend == nil {
			t.suspendAccess.Unlock()
			return E.New("Tailscale is not ready yet")
		}
		_, err := localBackend.EditPrefs(&ipn.MaskedPrefs{
			WantRunning:    true,
			WantRunningSet: true,
		})
		if err != nil {
			t.suspendAccess.Unlock()
			return err
		}
		resumeDone = make(chan struct{})
		t.resumeDone = resumeDone
		if t.runtimePhysical != nil {
			if err := t.runtimePhysical.launch(func() { t.awaitRunning(localBackend, resumeDone) }); err != nil {
				t.resumeDone = nil
				close(resumeDone)
				t.suspendAccess.Unlock()
				return err
			}
		} else {
			go t.awaitRunning(localBackend, resumeDone)
		}
	}
	t.suspendAccess.Unlock()
	select {
	case <-resumeDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	if t.suspended.Load() {
		return E.New("Tailscale backend is not running")
	}
	return nil
}

func (t *Endpoint) awaitRunning(localBackend *ipnlocal.LocalBackend, resumeDone chan struct{}) {
	running := localBackend.State() == ipn.Running
	if !running {
		watchCtx, cancel := context.WithTimeout(t.ctx, C.TCPTimeout)
		localBackend.WatchNotifications(watchCtx, ipn.NotifyInitialState, nil, func(notify *ipn.Notify) bool {
			if notify.State != nil && *notify.State == ipn.Running {
				running = true
				return false
			}
			return notify.ErrMessage == nil
		})
		cancel()
	}
	t.suspendAccess.Lock()
	t.resumeDone = nil
	if running {
		t.suspended.Store(false)
		if t.suspendPending.Load() && t.idleRequested.Load() {
			t.suspendLocked()
		}
	} else {
		_, err := localBackend.EditPrefs(&ipn.MaskedPrefs{
			WantRunning:    false,
			WantRunningSet: true,
		})
		if err != nil {
			t.logger.Error(E.Cause(err, "revert resume"))
		}
	}
	t.suspendAccess.Unlock()
	close(resumeDone)
}

func (t *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if t.runtime != nil {
		return outbound.DialRuntimeConn(ctx, t.runtime.source, func(ctx context.Context) (net.Conn, error) {
			child, owned, leave, err := t.runtimeBoundChild(ctx)
			if err != nil {
				return nil, err
			}
			defer leave()
			return child.DialContext(owned, network, destination)
		})
	}

	switch network {
	case N.NetworkTCP:
		t.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if !t.started.Load() {
		return nil, E.New("Tailscale is not ready yet")
	}
	resumeErr := t.resume(ctx)
	if resumeErr != nil {
		return nil, resumeErr
	}
	if destination.IsDomain() {
		destinationAddresses, err := t.runtimeLookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, t, network, destination, destinationAddresses)
	}
	if t.systemDialer != nil {
		return t.systemDialer.DialContext(ctx, network, destination)
	}
	address4, address6 := t.server.TailscaleIPs()
	local := address4
	if destination.IsIPv6() {
		local = address6
	}
	if !local.IsValid() {
		return nil, E.New("missing Tailscale address for ", destination)
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		conn, err := t.stack.DialTCP(ctx, local, destination.AddrPort())
		if err != nil {
			return nil, err
		}
		return conn, nil
	case N.NetworkUDP:
		conn, err := t.stack.DialUDP(netip.AddrPortFrom(local, 0), destination.AddrPort())
		if err != nil {
			return nil, err
		}
		return conn, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (t *Endpoint) listenPacketWithAddress(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !t.started.Load() {
		return nil, E.New("Tailscale is not ready yet")
	}
	resumeErr := t.resume(ctx)
	if resumeErr != nil {
		return nil, resumeErr
	}
	if t.systemDialer != nil {
		return t.systemDialer.ListenPacket(ctx, destination)
	}
	address4, address6 := t.server.TailscaleIPs()
	local := address4
	if destination.IsIPv6() {
		local = address6
	}
	if !local.IsValid() {
		return nil, E.New("missing Tailscale address for ", destination)
	}
	conn, err := t.stack.ListenUDP(netip.AddrPortFrom(local, 0))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (t *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if t.runtime != nil {
		var address netip.Addr
		packet, err := outbound.ListenRuntimePacket(ctx, t.runtime.source, func(ctx context.Context) (net.PacketConn, error) {
			child, owned, leave, err := t.runtimeBoundChild(ctx)
			if err != nil {
				return nil, err
			}
			defer leave()
			var packet net.PacketConn
			packet, address, err = child.ListenPacketWithDestination(owned, destination)
			return packet, err
		})
		return packet, address, err
	}

	t.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsDomain() {
		destinationAddresses, err := t.runtimeLookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		var errors []error
		for _, address := range destinationAddresses {
			packetConn, packetErr := t.listenPacketWithAddress(ctx, M.SocksaddrFrom(address, destination.Port))
			if packetErr == nil {
				return iponly.NewPacketConn(t.logger, packetConn), address, nil
			}
			errors = append(errors, packetErr)
		}
		return nil, netip.Addr{}, E.Errors(errors...)
	}
	packetConn, err := t.listenPacketWithAddress(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(t.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(t.logger, packetConn), netip.Addr{}, nil
}

func (t *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := t.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (t *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	routeRouter := t.router
	inboundTag := t.Tag()
	if t.runtimePhysical != nil {
		b, owned, release, err := t.runtimePhysical.bindingContext(ctx, true)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer release()
		ctx = owned
		routeRouter = b.router
		inboundTag = b.logical.Tag()
	}

	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = inboundTag
	metadata.InboundType = t.Type()
	metadata.Source = source
	destinationAddress := tsaddr.UnmapVia(destination.Addr)
	if destinationAddress != destination.Addr {
		destination.Addr = destinationAddress
	} else {
		addr4, addr6 := t.server.TailscaleIPs()
		switch destination.Addr {
		case addr4:
			destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
		case addr6:
			destination.Addr = netip.IPv6Loopback()
		}
	}
	metadata.Destination = destination
	t.logger.InfoContext(ctx, "inbound connection from ", source)
	t.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	routeRouter.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	routeRouter := t.router
	inboundTag := t.Tag()
	if t.runtimePhysical != nil {
		b, owned, release, err := t.runtimePhysical.bindingContext(ctx, true)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer release()
		ctx = owned
		routeRouter = b.router
		inboundTag = b.logical.Tag()
	}

	ctx = log.ContextWithNewID(ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = inboundTag
	metadata.InboundType = t.Type()
	metadata.Source = source
	originDestination := destination
	destinationAddress := tsaddr.UnmapVia(destination.Addr)
	if destinationAddress != destination.Addr {
		destination.Addr = destinationAddress
	} else {
		addr4, addr6 := t.server.TailscaleIPs()
		switch destination.Addr {
		case addr4:
			destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
		case addr6:
			destination.Addr = netip.IPv6Loopback()
		}
	}
	if destination != originDestination {
		metadata.OriginDestination = originDestination
		conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), originDestination, destination)
	}
	metadata.Destination = destination
	t.logger.InfoContext(ctx, "inbound packet connection from ", source)
	t.logger.InfoContext(ctx, "inbound packet connection to ", metadata.Destination)
	routeRouter.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (t *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	if t.runtime != nil {
		child, leave, err := t.runtimeChild(true)
		if err != nil {
			return false
		}
		defer leave()
		return child.PreferredDomain(metadata, domain)
	}

	domains := t.domains.Load()
	if domains == nil {
		return false
	}
	canonicalDomain := mDNS.CanonicalName(domain)
	if slices.Contains(domains.searchDomains, canonicalDomain) {
		return true
	}
	var magicHosts nDNSResolver.MagicDNSHosts
	if t.started.Load() {
		magicHosts = t.server.ExportLocalBackend().ExportMagicDNSHosts()
	}
	return domains.match(magicHosts, canonicalDomain, !strings.Contains(domain, "."))
}

func (t *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if t.runtime != nil {
		child, leave, err := t.runtimeChild(true)
		if err != nil {
			return false
		}
		defer leave()
		return child.PreferredAddress(metadata, address)
	}

	if !t.started.Load() {
		return false
	}
	peer, found := t.server.ExportLocalBackend().PeerForIP(address)
	return found && !peer.IsSelf && peer.Route.Bits() > 0
}

func (t *Endpoint) onReconfig(cfg *wgcfg.Config, routerCfg *router.Config, dnsCfg *tsDNS.Config) {
	t.reconfigAccess.Lock()
	defer t.reconfigAccess.Unlock()
	if t.runtimePhysical != nil {
		leave, err := t.runtimePhysical.callbacks.Acquire()
		if err != nil {
			return
		}
		defer leave()
	}
	if cfg == nil || dnsCfg == nil {
		return
	}
	// The engine invokes the listener on every Reconfig call, including
	// unchanged ones: SSH policy lives only in the netmap, outside the
	// three configs, so the SSH hook must run before the change check.
	if t.sshReconfigHook != nil {
		t.sshReconfigHook(cfg, routerCfg, dnsCfg)
	}
	if t.cfg != nil && reflect.DeepEqual(t.cfg, cfg) &&
		t.routerCfg != nil && reflect.DeepEqual(t.routerCfg, routerCfg) &&
		t.dnsCfg != nil && reflect.DeepEqual(t.dnsCfg, dnsCfg) {
		if t.runtimePhysical != nil {
			t.runtimePhysical.reconfigured(t, cfg, routerCfg, dnsCfg)
		}
		return
	}
	t.cfg = cfg
	t.routerCfg = routerCfg
	t.dnsCfg = dnsCfg

	domains := newTailnetDomains(dnsCfg)
	t.domains.Store(&domains)

	if t.onReconfigHook != nil {
		t.onReconfigHook(cfg, routerCfg, dnsCfg)
	}
	if t.runtimePhysical != nil {
		t.runtimePhysical.reconfigured(t, cfg, routerCfg, dnsCfg)
	}
}

type endpointDialer struct {
	N.Dialer
	logger logger.ContextLogger
}

func (d *endpointDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		d.logger.InfoContext(ctx, "output connection to ", destination)
	case N.NetworkUDP:
		d.logger.InfoContext(ctx, "output packet connection to ", destination)
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *endpointDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.logger.InfoContext(ctx, "output packet connection")
	return d.Dialer.ListenPacket(ctx, destination)
}

type dnsConfigurtor struct {
	baseConfig tsDNS.OSConfig
}

func (c *dnsConfigurtor) SetDNS(cfg tsDNS.OSConfig) error {
	c.baseConfig = cfg
	return nil
}

func (c *dnsConfigurtor) SupportsSplitDNS() bool {
	return true
}

func (c *dnsConfigurtor) GetBaseConfig() (tsDNS.OSConfig, error) {
	return c.baseConfig, nil
}

func (c *dnsConfigurtor) Close() error {
	return nil
}

type peerDNSQueryHandler Endpoint

func (t *peerDNSQueryHandler) HandlePeerDNSQuery(ctx context.Context, query []byte, sourceAddress netip.AddrPort, allowName func(name string) bool) ([]byte, error) {
	dnsRouter := t.dnsRouter
	inboundTag := t.Tag()
	if t.runtimePhysical != nil {
		b, owned, leave, err := t.runtimePhysical.bindingContext(ctx, true)
		if err != nil {
			return nil, err
		}
		defer leave()
		ctx = owned
		dnsRouter = b.dns
		inboundTag = b.logical.Tag()
	}

	var message mDNS.Msg
	err := message.Unpack(query)
	if err != nil {
		return nil, err
	}
	for _, question := range message.Question {
		if allowName != nil && !allowName(question.Name) {
			return dns.FixedResponseStatus(&message, mDNS.RcodeRefused).Pack()
		}
	}
	var metadata adapter.InboundContext
	metadata.Inbound = inboundTag
	metadata.InboundType = t.Type()
	metadata.Source = M.SocksaddrFromNetIP(sourceAddress)
	response, err := dnsRouter.Exchange(adapter.WithContext(ctx, &metadata), &message, adapter.DNSQueryOptions{})
	if err != nil {
		if !R.IsRejected(err) && !E.IsClosedOrCanceled(err) {
			t.logger.ErrorContext(ctx, E.Cause(err, "process peer DNS query"))
		}
		return nil, err
	}
	compressedResponse := response.Copy()
	compressedResponse.Compress = true
	return compressedResponse.Pack()
}

package openconnect

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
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
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing-box/transport/device"
	openconnecttransport "github.com/sagernet/sing-box/transport/openconnect"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"go4.org/netipx"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.FlowOutbound                = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OnDemandEndpoint            = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
	_ tun.Port                            = (*Endpoint)(nil)
)

type Endpoint struct {
	endpointBase
	ctx                context.Context
	loopContext        context.Context
	cancelLoop         context.CancelFunc
	dnsRouter          adapter.DNSRouter
	outboundManager    adapter.OutboundManager
	detour             string
	clientOptions      openconnect.ClientOptions
	client             *openconnect.Client
	deviceOptions      *device.Options
	device             device.Device
	onDemand           bool
	server             string
	flavor             string
	stateAccess        sync.Mutex
	state              atomic.Pointer[clientState]
	dnsTransportAccess sync.Mutex
	dnsTransport       *DNSTransport
	deviceStarted      bool
	statusAccess       sync.Mutex
	statusUpdated      chan struct{}
	terminalError      string
	hotpCounter        atomic.Uint64
	hotp               *hotpReservation
	handoff            *runtimeClientHandoff
	logical            *Endpoint
}

type clientState struct {
	started          bool
	tunnelConfigured bool
	localAddresses   []netip.Prefix
	routeSet         *netipx.IPSet
	preferredDomains map[string]bool
	configuration    openconnecttransport.Configuration
	tunnelInfo       adapter.OpenConnectTunnelInfo
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.OpenConnectEndpointOptions) (adapter.Endpoint, error) {
	openConnectEndpoint, err := newPhysicalEndpoint(ctx, router, logger, tag, options)
	if err != nil {
		return nil, err
	}
	if C.RuntimeClientHandoff(runtime.GOOS, C.TypeOpenConnect, options.System) && openConnectEndpoint.runtime != nil {
		openConnectEndpoint.handoff = &runtimeClientHandoff{
			open: func(ctx context.Context) (*Endpoint, error) {
				restoredOptions := options
				if name := openConnectEndpoint.RuntimeSystemDeviceName(); name != "" {
					restoredOptions.Name = name
				}
				return newPhysicalEndpoint(ctx, router, logger, tag, restoredOptions)
			},
		}
		if err := adapter.DeferConstructionCleanup(ctx, openConnectEndpoint.RuntimeCloseAndWait); err != nil {
			return nil, err
		}
	}
	return openConnectEndpoint, nil
}

func newPhysicalEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.OpenConnectEndpointOptions) (*Endpoint, error) {
	tcpKeepAliveEnabled := options.TCPKeepAliveEnabled || options.TCPKeepAlive != 0 || options.TCPKeepAliveInterval != 0
	if tcpKeepAliveEnabled && options.DisableTCPKeepAlive {
		return nil, E.New("tcp_keep_alive_enabled conflicts with disable_tcp_keep_alive")
	}
	if !tcpKeepAliveEnabled {
		options.DisableTCPKeepAlive = true
	} else if options.TCPKeepAlive == 0 && options.TCPKeepAliveInterval == 0 {
		options.TCPKeepAliveSystemDefaults = true
	}
	if options.CSD != nil && options.CSD.WrapperPath != "" {
		err := adapter.CheckSecurityFeature(ctx, "OpenConnect `csd.wrapper_path`")
		if err != nil {
			return nil, err
		}
	}
	if options.HIP != nil && options.HIP.WrapperPath != "" {
		err := adapter.CheckSecurityFeature(ctx, "OpenConnect `hip.wrapper_path`")
		if err != nil {
			return nil, err
		}
	}
	if options.TNCC != nil && options.TNCC.WrapperPath != "" {
		err := adapter.CheckSecurityFeature(ctx, "OpenConnect `tncc.wrapper_path`")
		if err != nil {
			return nil, err
		}
	}
	options.UDPBindPort = options.DTLSLocalPort
	loopContext, cancelLoop := context.WithCancel(ctx)
	openConnectEndpoint := &Endpoint{
		endpointBase: endpointBase{
			Adapter: endpoint.NewAdapterWithDialerOptions(C.TypeOpenConnect, tag, []string{N.NetworkTCP, N.NetworkUDP, N.NetworkICMP}, options.DialerOptions),
			router:  router,
			logger:  logger,
			system:  options.System,
			network: service.FromContext[adapter.NetworkManager](ctx),
		},
		ctx:             ctx,
		loopContext:     loopContext,
		cancelLoop:      cancelLoop,
		dnsRouter:       service.FromContext[adapter.DNSRouter](ctx),
		outboundManager: service.FromContext[adapter.OutboundManager](ctx),
		detour:          options.Detour,
		statusUpdated:   make(chan struct{}),
		onDemand:        options.OnDemand,
	}
	openConnectEndpoint.state.Store(new(clientState))
	if err := openConnectEndpoint.initializeRuntime(ctx); err != nil {
		cancelLoop()
		return nil, err
	}
	logger = openConnectEndpoint.logger
	if openConnectEndpoint.runtime != nil {
		openConnectEndpoint.runtime.scope.Add(func() error { cancelLoop(); return nil })
	}
	success := false
	defer func() {
		if success {
			return
		}
		cancelLoop()
	}()
	server := options.Server
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	serverURL, err := url.Parse(server)
	if err != nil {
		return nil, E.Cause(err, "parse server")
	}
	serverPort := serverURL.Port()
	if serverPort == "" {
		serverPort = "443"
	}
	openConnectEndpoint.server = net.JoinHostPort(serverURL.Hostname(), serverPort)
	openConnectEndpoint.flavor = options.Flavor
	if openConnectEndpoint.flavor == "" {
		openConnectEndpoint.flavor = openconnect.FlavorAnyConnect
	}
	serverAddress, serverAddressErr := netip.ParseAddr(serverURL.Hostname())
	remoteIsDomain := serverURL.Hostname() != "" && serverAddressErr != nil && !serverAddress.IsValid()
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   remoteIsDomain,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}
	udpTimeout := C.UDPTimeout
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	openConnectEndpoint.deviceOptions = &device.Options{
		Context:             ctx,
		Logger:              logger,
		System:              options.System,
		ExclusiveDevice:     C.IsLinux && openConnectEndpoint.runtime != nil,
		Handler:             openConnectEndpoint,
		UDPTimeout:          udpTimeout,
		ICMPTimeout:         C.ICMPTimeout,
		UDPMapping:          tun.NATMapping(options.UDPMapping),
		UDPFiltering:        tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:           options.UDPNATMax,
		InterfaceFinder:     networkManager.InterfaceFinder(),
		Name:                options.Name,
		NamePrefix:          "oc",
		MTU:                 openconnecttransport.DefaultMTU,
		PacketFrontHeadroom: openconnect.PacketHeadroom,
		PacketRearHeadroom:  openconnect.PacketRearHeadroom,
		Configuration: device.Configuration{
			MTU: openconnecttransport.DefaultMTU,
		},
	}
	if openConnectEndpoint.runtime != nil {
		outboundDialer = openConnectEndpoint.runtime.wrapDialer(outboundDialer)
	}
	clientOptions, err := openConnectEndpoint.buildClientOptions(options, outboundDialer)
	if err != nil {
		return nil, err
	}
	client, err := openconnect.NewClient(clientOptions)
	if err != nil {
		return nil, err
	}
	openConnectEndpoint.clientOptions = clientOptions
	openConnectEndpoint.client = client
	if err := openConnectEndpoint.bindHOTPCounter(client); err != nil {
		_ = client.Close()
		return nil, err
	}
	if openConnectEndpoint.runtime != nil {
		openConnectEndpoint.runtime.connected = client.Ready
		if err := openConnectEndpoint.runtime.installNative(client.Close); err != nil {
			return nil, err
		}
		openConnectEndpoint.runtime.scope.Add(openConnectEndpoint.closeNativeClient)
	}
	success = true
	return openConnectEndpoint, nil
}

func (e *Endpoint) buildClientOptions(options option.OpenConnectEndpointOptions, outboundDialer N.Dialer) (openconnect.ClientOptions, error) {
	var tlsConfig *tls.Config
	if options.TLS.Insecure {
		tlsConfig = &tls.Config{InsecureSkipVerify: true}
	}
	certificateAuthority, err := materialSource(e.loopContext, "tls.certificate_authority", options.TLS.CertificateAuthority, options.TLS.CertificateAuthorityPath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	clientCertificate, err := materialSource(e.loopContext, "tls.client_certificate", options.TLS.ClientCertificate, options.TLS.ClientCertificatePath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	clientKey, err := materialSource(e.loopContext, "tls.client_key", options.TLS.ClientKey, options.TLS.ClientKeyPath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	mcaCertificate, err := materialSource(e.loopContext, "tls.mca_certificate", options.TLS.MCACertificate, options.TLS.MCACertificatePath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	mcaKey, err := materialSource(e.loopContext, "tls.mca_key", options.TLS.MCAKey, options.TLS.MCAKeyPath)
	if err != nil {
		return openconnect.ClientOptions{}, err
	}
	var tokenOptions *openconnect.TokenOptions
	if options.Token != nil {
		tokenOptions = &openconnect.TokenOptions{
			Mode:       options.Token.Mode,
			Secret:     options.Token.Secret,
			SecretPath: materialPath(e.loopContext, options.Token.SecretPath),
			PIN:        options.Token.PIN,
			Password:   options.Token.Password,
			DeviceID:   options.Token.DeviceID,
			Counter:    options.Token.Counter,
		}
		if tokenOptions.Mode == openconnect.TokenModeHOTP {
			e.hotpCounter.Store(tokenOptions.Counter)
			tokenOptions.UpdateCounter = func(_ context.Context, counter uint64) error {
				e.hotpCounter.Store(counter)
				return nil
			}
		}
	}
	wrapperPath := func(path string) string {
		if C.IsWindows && strings.ContainsAny(path, `:\/`) {
			return materialPath(e.loopContext, path)
		}
		return path
	}
	var csdOptions *openconnect.CSDOptions
	var mobileOptions *openconnect.MobileOptions
	if options.Mobile != nil {
		mobileOptions = &openconnect.MobileOptions{
			PlatformVersion: options.Mobile.PlatformVersion,
			DeviceType:      options.Mobile.DeviceType,
			DeviceUniqueID:  options.Mobile.DeviceUniqueID,
		}
	}
	if options.CSD != nil {
		csdOptions = &openconnect.CSDOptions{WrapperPath: wrapperPath(options.CSD.WrapperPath)}
	}
	var hipOptions *openconnect.HIPOptions
	if options.HIP != nil {
		hipOptions = &openconnect.HIPOptions{WrapperPath: wrapperPath(options.HIP.WrapperPath)}
	}
	var tnccOptions *openconnect.TNCCOptions
	if options.TNCC != nil {
		tnccCertificates := make([]openconnect.Material, 0, len(options.TNCC.Certificates))
		for i, certificateOptions := range options.TNCC.Certificates {
			certificate, certificateErr := materialSource(e.loopContext, "tncc.certificates["+strconv.Itoa(i)+"].certificate", certificateOptions.Certificate, certificateOptions.CertificatePath)
			if certificateErr != nil {
				return openconnect.ClientOptions{}, certificateErr
			}
			tnccCertificates = append(tnccCertificates, certificate)
		}
		tnccOptions = &openconnect.TNCCOptions{
			WrapperPath:                  options.TNCC.WrapperPath,
			DeviceID:                     options.TNCC.DeviceID,
			UserAgent:                    options.TNCC.UserAgent,
			MachineIdentificationEnabled: options.TNCC.MachineIdentificationEnabled,
			Certificates:                 tnccCertificates,
		}
	}
	var fortinetHostCheckOptions *openconnect.FortinetHostCheckOptions
	if options.FortinetHostCheck != nil {
		fortinetHostCheckOptions = &openconnect.FortinetHostCheckOptions{
			HostCheck:           options.FortinetHostCheck.HostCheck,
			CheckVirtualDesktop: options.FortinetHostCheck.CheckVirtualDesktop,
		}
	}
	formEntries := common.Map(options.FormEntries, func(entry option.OpenConnectFormEntryOptions) openconnect.FormEntry {
		return openconnect.FormEntry{
			FormID:        entry.FormID,
			SubmissionKey: entry.SubmissionKey,
			Name:          entry.Name,
			Value:         entry.Value,
			Promote:       entry.Promote,
		}
	})
	return openconnect.ClientOptions{
		Context:                        e.loopContext,
		Server:                         options.Server,
		Flavor:                         options.Flavor,
		Username:                       options.Username,
		Password:                       options.Password,
		AuthGroup:                      options.AuthGroup,
		Cookie:                         options.Cookie,
		Token:                          tokenOptions,
		ReportedOS:                     options.ReportedOS,
		UserAgent:                      options.UserAgent,
		Version:                        options.Version,
		LocalHostname:                  options.LocalHostname,
		Mobile:                         mobileOptions,
		CSD:                            csdOptions,
		HIP:                            hipOptions,
		TNCC:                           tnccOptions,
		FortinetHostCheck:              fortinetHostCheckOptions,
		NoUDP:                          options.NoUDP,
		DTLSLocalPort:                  options.DTLSLocalPort,
		CompressionDisabled:            options.CompressionDisabled,
		CompressionMode:                options.CompressionMode,
		IPv6Disabled:                   options.IPv6Disabled,
		HTTPKeepAliveDisabled:          options.HTTPKeepAliveDisabled,
		XMLPostDisabled:                options.XMLPostDisabled,
		ExternalAuthDisabled:           options.ExternalAuthDisabled,
		PasswordAuthenticationDisabled: options.PasswordAuthenticationDisabled,
		PFS:                            options.PFS,
		MTU:                            options.MTU,
		BaseMTU:                        options.BaseMTU,
		DPDInterval:                    time.Duration(options.DPDInterval),
		ReconnectTimeout:               time.Duration(options.ReconnectTimeout),
		TrojanInterval:                 time.Duration(options.TrojanInterval),
		QueueLength:                    options.QueueLength,
		AllowInsecureCrypto:            options.AllowInsecureCrypto,
		TLSConfig: openconnect.ClientTLSOptions{
			Config:               tlsConfig,
			ServerName:           options.TLS.ServerName,
			PeerFingerprints:     options.TLS.PeerFingerprint,
			SystemTrustDisabled:  options.TLS.SystemTrustDisabled,
			CertificateAuthority: certificateAuthority,
			Certificate:          clientCertificate,
			Key:                  clientKey,
			KeyPassword:          options.TLS.ClientKeyPassword,
			MCACertificate:       mcaCertificate,
			MCAKey:               mcaKey,
			MCAKeyPassword:       options.TLS.MCAKeyPassword,
		},
		FormEntries:           formEntries,
		Dialer:                outboundDialer,
		ProxiedDialer:         options.Detour != "",
		Logger:                e.logger,
		OnTunnelConfiguration: e.handleTunnelConfiguration,
	}, nil
}

func (e *Endpoint) handleTunnelConfiguration(event openconnect.TunnelConfigurationEvent) error {
	if e.runtime != nil {
		leave, err := e.runtime.callbacks.Acquire()
		if err != nil {
			return err
		}
		defer leave()
	}
	configuration := configurationFromClientEvent(event)
	defer e.notifyStatusUpdated()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	e.updateState(func(state *clientState) {
		state.tunnelConfigured = false
	})
	routeSet, err := buildIPSet(configuration.Routes, configuration.ExcludedRoutes)
	if err != nil {
		return E.Cause(err, "build route set")
	}
	err = e.device.UpdateConfiguration(device.Configuration{
		MTU:     configuration.MTU,
		Address: configuration.Addresses,
	})
	if err != nil {
		return E.Cause(err, "update device configuration")
	}
	if !e.deviceStarted {
		err = e.device.Start()
		if err != nil {
			return E.Cause(err, "start device")
		}
		e.deviceStarted = true
		if e.system && e.runtime != nil && C.RuntimeClientHandoff(runtime.GOOS, C.TypeOpenConnect, true) {
			if err := e.network.UpdateInterfaces(); err != nil {
				return E.Cause(err, "refresh system endpoint interface")
			}
		}
	}
	preferredDomains := buildPreferredDomains(configuration)
	var ipv4Addresses []netip.Prefix
	var ipv6Addresses []netip.Prefix
	for _, address := range configuration.Addresses {
		if address.Addr().Is4() {
			ipv4Addresses = append(ipv4Addresses, address)
		} else if address.Addr().Is6() {
			ipv6Addresses = append(ipv6Addresses, address)
		}
	}
	e.updateState(func(state *clientState) {
		connectedSince := state.tunnelInfo.ConnectedSince
		if event.Reason == openconnect.TunnelConfigurationEventInitial ||
			event.Reason == openconnect.TunnelConfigurationEventReestablishment ||
			connectedSince.IsZero() {
			connectedSince = time.Now()
		}
		state.tunnelConfigured = true
		state.localAddresses = configuration.Addresses
		state.routeSet = routeSet
		state.preferredDomains = preferredDomains
		state.configuration = configuration
		state.tunnelInfo = adapter.OpenConnectTunnelInfo{
			Server:         e.server,
			Flavor:         e.flavor,
			Transport:      state.tunnelInfo.Transport,
			IPv4:           ipv4Addresses,
			IPv6:           ipv6Addresses,
			DNS:            configuration.DNS,
			MTU:            configuration.MTU,
			ConnectedSince: connectedSince,
		}
	})
	owner := e
	if e.logical != nil {
		owner = e.logical
	}
	owner.dnsTransportAccess.Lock()
	dnsTransport := owner.dnsTransport
	owner.dnsTransportAccess.Unlock()
	if dnsTransport != nil {
		dnsTransport.updateConfiguration(configuration)
	}
	return nil
}

func (e *Endpoint) updateState(update func(state *clientState)) {
	newState := *e.state.Load()
	update(&newState)
	e.state.Store(&newState)
}

func (e *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		if e.runtime == nil && e.clientOptions.ProxiedDialer {
			detour, loaded := e.outboundManager.Outbound(e.detour)
			if loaded && detour.Type() == C.TypeDirect {
				e.clientOptions.ProxiedDialer = false
				client, err := openconnect.NewClient(e.clientOptions)
				if err != nil {
					return err
				}
				if err := e.bindHOTPCounter(client); err != nil {
					return E.Errors(err, client.Close())
				}
				err = e.client.Close()
				if err != nil {
					return E.Errors(E.Cause(err, "close client"), client.Close())
				}
				e.client = client
			}
		}
		scope.Add(func() error {
			e.notifyStatusUpdated()
			return nil
		})
		scope.Add(func() error {
			e.cancelLoop()
			return nil
		})
		e.deviceOptions.MemoryPressure = oomkiller.MemoryPressure(e.loopContext)
		tunnelDevice, err := device.New(*e.deviceOptions)
		if err != nil {
			return err
		}
		scope.Add(func() error { return device.CloseAndWait(tunnelDevice) })
		tunnelDevice.SetPacketWriter(e.writePacketBuffers)
		e.stateAccess.Lock()
		e.device = tunnelDevice
		e.stateAccess.Unlock()
		e.deviceOptions = nil
	case adapter.StartStatePostStart:
		var loopGroup sync.WaitGroup
		scope.Add(func() error {
			loopGroup.Wait()
			return nil
		})
		scope.Add(e.closeNativeClient)
		err := e.client.Start()
		if err != nil {
			return err
		}

		e.stateAccess.Lock()
		e.updateState(func(state *clientState) {
			state.started = true
		})
		e.stateAccess.Unlock()
		scope.Add(func() error {
			e.stateAccess.Lock()
			e.updateState(func(state *clientState) {
				state.started = false
			})
			e.stateAccess.Unlock()
			return nil
		})
		loopGroup.Go(func() {
			e.readLoop(scope.Context())
		})
		loopGroup.Go(func() {
			e.watchAuthForms(scope.Context())
		})
		loopGroup.Go(func() {
			e.watchActiveTransport(scope.Context())
		})
	}
	return nil
}

func (e *Endpoint) readLoop(ctx context.Context) {
	for {
		packetBuffers, err := e.client.ReadDataPackets(ctx)
		if err != nil {
			if E.IsClosedOrCanceled(err) || ctx.Err() != nil {
				return
			}
			e.logger.Error(E.Cause(err, "client terminated"))
			e.setTerminalError(err)
			return
		}
		err = e.device.WriteInboundBuffers(packetBuffers)
		buf.ReleaseMulti(packetBuffers)
		if err != nil {
			if E.IsCanceled(err) || ctx.Err() != nil {
				return
			}
			e.logger.Debug(E.Cause(err, "write packet to device"))
		}
	}
}

func (e *Endpoint) InterfaceUpdated(ctx context.Context) {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return
		}
		defer leave()
	}
	e.client.RestartSession()
}

func (e *Endpoint) OnDemand() bool {
	return e.onDemand
}

func (e *Endpoint) SetKeepIdleConnections(keep bool) {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return
		}
		defer leave()
	}
	e.keepConnection(keep)
}

func (e *Endpoint) waitReady(ctx context.Context) error {
	if !e.onDemand {
		if !e.ready() || !e.client.Ready() {
			return E.New("endpoint is not ready yet")
		}
		return nil
	}
	if !e.keepConnection(true) {
		return net.ErrClosed
	}
	waitCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	return e.waitConfigured(waitCtx)
}

func (e *Endpoint) waitClientReady(ctx context.Context) error {
	// Status and authentication responses require a published endpoint.
	if e.runtime != nil && !e.runtime.gate.Load() {
		return e.client.WaitReadyUnattended(ctx)
	}
	return e.client.WaitReady(ctx)
}

func (e *Endpoint) waitConfigured(ctx context.Context) error {
	if err := e.waitClientReady(ctx); err != nil {
		return err
	}
	for {
		e.statusAccess.Lock()
		statusUpdated := e.statusUpdated
		terminalError := e.terminalError
		e.statusAccess.Unlock()
		if terminalError != "" {
			return E.New(terminalError)
		}
		if e.ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-statusUpdated:
		}
	}
}

func (e *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (e *Endpoint) RuntimeSystemDeviceName() string {
	e = e.activePhysical()
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	return device.SystemInterfaceName(e.device)
}

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return netip.Addr{}, netip.Addr{}
		}
		defer leave()
	}
	return e.device.PortAddresses()
}

func (e *Endpoint) PortMTU() uint32 {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return 0
		}
		defer leave()
	}
	return e.device.PortMTU()
}

func (e *Endpoint) UpstreamPort() any {
	if e.runtime != nil {
		return e
	}
	return e.device
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return err
		}
		defer leave()
	}
	return e.device.AttachReturn(returnPath)
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			// Only an open endpoint accepts a return path; a closed endpoint took it down with its device.
			return nil
		}
		defer leave()
	}
	return e.device.DetachReturn(returnPath)
}

func (e *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	if e.runtime != nil && !e.runtime.ingress.Load() {
		return tun.FlowVerdict{Action: tun.ActionDrop}
	}
	if e.runtime != nil {
		leave, err := e.runtime.callbacks.Acquire()
		if err != nil {
			return tun.FlowVerdict{Action: tun.ActionDrop}
		}
		defer leave()
	}
	return e.judgeFlow(e.loopContext, e, e.state.Load().localAddresses, network, source, destination, firstPacket)
}

func (e *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	e.NewDNSPacketEx(e.loopContext, payload, source, destination, writer)
}

// NewDNSPacketEx forwards the borrowed packet admission synchronously.
// HijackDNSPacket owns the fork before asynchronous DNS work is published.
func (e *Endpoint) NewDNSPacketEx(ctx context.Context, payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	if e.runtime != nil && !e.runtime.ingress.Load() {
		return
	}
	if e.runtime != nil {
		leave, err := e.runtime.callbacks.Acquire()
		if err != nil {
			return
		}
		defer leave()
	}
	if e.runtime != nil {
		owned, release, err := adapter.AcquireRuntimeOperation(ctx, e.runtime.source)
		if err != nil {
			return
		}
		defer release()
		ctx = owned
	}
	e.newDNSPacket(log.ContextWithNewID(ctx), e, payload, source, destination, writer)
}

func (e *Endpoint) ready() bool {
	state := e.state.Load()
	return state.started && state.tunnelConfigured
}

func (e *Endpoint) WritePackets(packets [][]byte) error {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return err
		}
		defer leave()
	}
	if e.onDemand {
		if !e.keepConnection(true) {
			return net.ErrClosed
		}
	}
	if !e.ready() {
		return E.New("endpoint is not ready yet")
	}
	err := e.client.WriteDataPackets(packets)
	if E.IsMulti(err, openconnect.ErrDataChannelNotReady) {
		return E.New("endpoint is not ready yet")
	}
	return err
}

func (e *Endpoint) writePacketBuffers(packetBuffers []*buf.Buffer) error {
	if e.runtime != nil {
		leave, err := e.runtime.callbacks.Acquire()
		if err != nil {
			buf.ReleaseMulti(packetBuffers)
			return err
		}
		defer leave()
	}
	if e.onDemand {
		if !e.keepConnection(true) {
			buf.ReleaseMulti(packetBuffers)
			return net.ErrClosed
		}
	}
	if !e.ready() {
		buf.ReleaseMulti(packetBuffers)
		return nil
	}
	err := e.client.WriteDataPacketBuffers(packetBuffers)
	if E.IsMulti(err, openconnect.ErrDataChannelNotReady) {
		return nil
	}
	return err
}

func (e *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if e.runtime != nil && !e.runtime.ingress.Load() {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	if e.runtime != nil {
		leave, err := e.runtime.callbacks.Acquire()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer leave()
	}
	if e.runtime != nil {
		var err error
		ctx, conn, onClose, err = outbound.WrapRuntimeInboundConn(ctx, e.runtime.source, conn, onClose)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
	}
	e.newConnection(ctx, e, e.state.Load().localAddresses, conn, source, destination, onClose)
}

func (e *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	if e.runtime != nil && !e.runtime.ingress.Load() {
		N.CloseOnHandshakeFailure(conn, onClose, net.ErrClosed)
		return
	}
	if e.runtime != nil {
		leave, err := e.runtime.callbacks.Acquire()
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		defer leave()
	}
	if e.runtime != nil {
		var err error
		ctx, conn, onClose, err = outbound.WrapRuntimeInboundPacketConn(ctx, e.runtime.source, conn, onClose)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
	}
	e.newPacketConnection(ctx, e, e.state.Load().localAddresses, conn, source, destination, onClose)
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	e = e.activePhysical()
	if e.runtime == nil {
		return e.dialContext(ctx, network, destination)
	}
	return outbound.DialRuntimeConn(ctx, e.runtime.source, func(ctx context.Context) (net.Conn, error) {
		leave, err := e.runtime.acquire()
		if err != nil {
			return nil, err
		}
		defer leave()
		return e.dialContext(ctx, network, destination)
	})
}

func (e *Endpoint) dialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		e.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, readyErr
	}
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, e.device, network, destination, destinationAddresses)
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return e.device.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e = e.activePhysical()
	if e.runtime == nil {
		return e.listenPacketWithDestination(ctx, destination)
	}
	var address netip.Addr
	packet, err := outbound.ListenRuntimePacket(ctx, e.runtime.source, func(ctx context.Context) (net.PacketConn, error) {
		leave, err := e.runtime.acquire()
		if err != nil {
			return nil, err
		}
		defer leave()
		var packet net.PacketConn
		packet, address, err = e.listenPacketWithDestination(ctx, destination)
		return packet, err
	})
	return packet, address, err
}

func (e *Endpoint) listenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	e.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	readyErr := e.waitReady(ctx)
	if readyErr != nil {
		return nil, netip.Addr{}, readyErr
	}
	if destination.IsDomain() {
		destinationAddresses, err := e.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, e.device, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(e.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := e.device.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(e.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(e.logger, packetConn), netip.Addr{}, nil
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := e.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (e *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return false
		}
		defer leave()
	}
	state := e.state.Load()
	if !state.started || !state.tunnelConfigured || !e.client.Ready() {
		return false
	}
	canonicalDomain := canonicalOpenConnectDomain(domain)
	return openConnectDomainMatchesAny(canonicalDomain, state.preferredDomains)
}

func (e *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	e = e.activePhysical()
	if e.runtime != nil {
		leave, err := e.runtime.acquire()
		if err != nil {
			return false
		}
		defer leave()
	}
	state := e.state.Load()
	if !state.started || !state.tunnelConfigured || state.routeSet == nil || !e.client.Ready() {
		return false
	}
	return state.routeSet.Contains(address)
}

var _ tun.DNSPacketHandlerEx = (*Endpoint)(nil)

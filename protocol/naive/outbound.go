//go:build with_naive_outbound

package naive

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"strings"

	"github.com/sagernet/cronet-go"
	_ "github.com/sagernet/cronet-go/all"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.NaiveOutboundOptions](registry, C.TypeNaive, NewOutbound)
}

const RuntimeClientSharing = true

type runtimeClientKey struct{}

type poolProbeResolver interface{ PoolProbeResolverEligible() bool }

// NewRuntimeClientGroup constructs the shared slot with the physical node's
// context and scope. The returned binding is used by the members of each graph
// retaining the node; each registers its server with the slot's registry.
func NewRuntimeClientGroup(ctx context.Context, logger log.ContextLogger, options option.NaiveOutboundOptions) (func(context.Context) context.Context, error) {
	if _, bound := adapter.RuntimeResourceSourceFromContext(ctx); !bound {
		return nil, errors.New("shared Naive client requires a runtime owner")
	}
	clients, err := newNaiveClientSlot(ctx, logger, options, new(cronet.NaiveServerRegistry))
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) context.Context {
		return context.WithValue(ctx, runtimeClientKey{}, clients)
	}, nil
}

var (
	_ adapter.OutboundWithMultiplex = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper  = (*Outbound)(nil)
)

type Outbound struct {
	runtime *outboundRuntime
	outbound.Adapter
	ctx       context.Context
	logger    logger.ContextLogger
	clients   *naiveClientSlot
	server    *naiveServer
	uotClient *uot.Client
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options option.NaiveOutboundOptions) (adapter.Outbound, error) {
	clients, _ := ctx.Value(runtimeClientKey{}).(*naiveClientSlot)
	var server *naiveServer
	if clients != nil {
		server = &naiveServer{slot: clients, options: clients.options}
		server.options.Registry = nil
		err := setNaiveServerOptions(ctx, options, &server.options)
		if err != nil {
			return nil, err
		}
		server.NaiveServer, err = clients.options.Registry.Register(server.options)
		if err != nil {
			// The name is registered for another address, e.g. by a retiring member.
			logger.Debug("use a dedicated engine: ", err)
			clients, server = nil, nil
		}
	}
	var runtime *outboundRuntime
	var dialer N.Dialer
	if clients == nil {
		var err error
		clients, err = newNaiveClientSlot(ctx, logger, options, nil)
		if err != nil {
			return nil, err
		}
		runtime, dialer = clients.owner, clients
	} else {
		runtime, dialer = newOutboundRuntime(ctx), server
		runtime.client = server
		clients.mu.Lock()
		if clients.servers == nil {
			clients.servers = make(map[*naiveServer]bool)
		}
		clients.servers[server] = true
		clients.keep = true
		clients.mu.Unlock()
		if err := runtime.install(ctx); err != nil {
			return nil, errors.Join(err, runtime.close())
		}
	}
	networks := []string{N.NetworkTCP}
	var uotClient *uot.Client
	uotOptions := common.PtrValueOrDefault(options.UDPOverTCP)
	if uotOptions.Enabled {
		uotClient = &uot.Client{Dialer: dialer, Version: uotOptions.Version}
		networks = append(networks, N.NetworkUDP)
	}
	return &Outbound{
		runtime:   runtime,
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeNaive, tag, networks, options.DialerOptions),
		ctx:       ctx,
		logger:    logger,
		clients:   clients,
		server:    server,
		uotClient: uotClient,
	}, nil
}

func newNaiveClientSlot(ctx context.Context, logger log.ContextLogger, options option.NaiveOutboundOptions, registry *cronet.NaiveServerRegistry) (result *naiveClientSlot, resultErr error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	if options.TLS.DisableSNI {
		return nil, E.New("disable_sni is not supported on naive outbound")
	}
	if options.TLS.Insecure {
		return nil, E.New("insecure is not supported on naive outbound")
	}
	if len(options.TLS.ALPN) > 0 {
		return nil, E.New("alpn is not supported on naive outbound")
	}
	if options.TLS.MinVersion != "" {
		return nil, E.New("min_version is not supported on naive outbound")
	}
	if options.TLS.MaxVersion != "" {
		return nil, E.New("max_version is not supported on naive outbound")
	}
	if len(options.TLS.CipherSuites) > 0 {
		return nil, E.New("cipher_suites is not supported on naive outbound")
	}
	if len(options.TLS.CurvePreferences) > 0 {
		return nil, E.New("curve_preferences is not supported on naive outbound")
	}
	if len(options.TLS.ClientCertificate) > 0 || options.TLS.ClientCertificatePath != "" {
		return nil, E.New("client_certificate is not supported on naive outbound")
	}
	if len(options.TLS.ClientKey) > 0 || options.TLS.ClientKeyPath != "" {
		return nil, E.New("client_key is not supported on naive outbound")
	}
	if options.TLS.Fragment || options.TLS.RecordFragment {
		return nil, E.New("fragment is not supported on naive outbound")
	}
	if options.TLS.KernelTx || options.TLS.KernelRx {
		return nil, E.New("kernel TLS is not supported on naive outbound")
	}
	if options.TLS.UTLS != nil && options.TLS.UTLS.Enabled {
		return nil, E.New("uTLS is not supported on naive outbound")
	}
	if options.TLS.Reality != nil && options.TLS.Reality.Enabled {
		return nil, E.New("reality is not supported on naive outbound")
	}

	runtime := newOutboundRuntime(ctx)
	constructed := false
	defer func() {
		if !constructed {
			resultErr = errors.Join(resultErr, runtime.close())
		}
	}()

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   true,
		ResolverOnDetour: true,
		NewDialer:        true,
	})
	if err != nil {
		return nil, err
	}

	var trustedRootCertificates string
	if len(options.TLS.Certificate) > 0 {
		trustedRootCertificates = strings.Join(options.TLS.Certificate, "\n")
	} else if options.TLS.CertificatePath != "" {
		content, err := filemanager.ReadFile(ctx, options.TLS.CertificatePath)
		if err != nil {
			return nil, E.Cause(err, "read certificate")
		}
		trustedRootCertificates = string(content)
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	var resolverForLogger func(log.ContextLogger) cronet.DNSResolverFunc
	var probeResolver poolProbeResolver
	var fixedFlowDNS bool
	if dnsRouter != nil {
		queryOptions := outboundDialer.(dialer.ResolveDialer).QueryOptions()
		// Native queries outside the synthetic proxy address must use a
		// resolver whose exact dial path can be verified after graph startup.
		if !queryOptions.UseRules && queryOptions.Policy == "" {
			probeResolver, _ = queryOptions.Transport.(poolProbeResolver)
			// The runtime graph gives the captured transport (explicit, default
			// or single implicit) an owner edge; the DNS router is not one.
			// A per-outbound resolver on an IP peer stays outside fixed flow DNS.
			resolver := options.DomainResolver
			fixedFlowDNS = queryOptions.Transport != nil && (options.ServerIsDomain() || resolver == nil || resolver.Server == "")
		}
		resolverForLogger = func(logger log.ContextLogger) cronet.DNSResolverFunc {
			return newDNSResolver(dnsRouter, queryOptions, logger)
		}
	}

	var quicCongestionControl cronet.QUICCongestionControl
	switch options.QUICCongestionControl {
	case "":
		quicCongestionControl = cronet.QUICCongestionControlDefault
	case "bbr":
		quicCongestionControl = cronet.QUICCongestionControlBBR
	case "bbr2":
		quicCongestionControl = cronet.QUICCongestionControlBBRv2
	case "cubic":
		quicCongestionControl = cronet.QUICCongestionControlCubic
	case "reno":
		quicCongestionControl = cronet.QUICCongestionControlReno
	default:
		return nil, E.New("unknown quic congestion control: ", options.QUICCongestionControl)
	}
	clientOptions := cronet.NaiveClientOptions{
		Context:                  ctx,
		Logger:                   logger,
		InsecureConcurrency:      options.InsecureConcurrency,
		ReceiveWindow:            options.ReceiveWindow.Value(),
		TrustedRootCertificates:  trustedRootCertificates,
		Dialer:                   outboundDialer,
		QUIC:                     options.QUIC,
		QUICCongestionControl:    quicCongestionControl,
		QUICSessionReceiveWindow: options.QUICSessionReceiveWindow.Value(),
		Registry:                 registry,
	}
	if err = setNaiveServerOptions(ctx, options, &clientOptions); err != nil {
		return nil, err
	}
	if resolverForLogger != nil {
		clientOptions.DNSResolver = resolverForLogger(logger)
	}
	clients := &naiveClientSlot{
		owner: runtime, options: clientOptions, resolverForLogger: resolverForLogger,
		poolProbeResolver: probeResolver, fixedFlowDNS: fixedFlowDNS, keep: true,
	}
	runtime.client = clients
	clients.current, err = clients.newIncarnation()
	if err != nil {
		return nil, err
	}
	if err = runtime.install(ctx); err != nil {
		return nil, err
	}
	clients.current.runtime.begin = runtime.begin
	constructed = true
	return clients, nil
}

// setNaiveServerOptions sets the server identity of clientOptions.
func setNaiveServerOptions(ctx context.Context, options option.NaiveOutboundOptions, clientOptions *cronet.NaiveClientOptions) error {
	clientOptions.ServerAddress = options.ServerOptions.Build()
	clientOptions.ServerName = options.TLS.ServerName
	if clientOptions.ServerName == "" {
		clientOptions.ServerName = clientOptions.ServerAddress.AddrString()
	}
	clientOptions.Username = options.Username
	clientOptions.Password = options.Password
	clientOptions.ExtraHeaders = make(map[string]string)
	for key, values := range options.ExtraHeaders.Build() {
		if len(values) > 0 {
			clientOptions.ExtraHeaders[key] = values[0]
		}
	}
	if options.TLS.ECH != nil && options.TLS.ECH.Enabled {
		clientOptions.ECHEnabled = true
		clientOptions.ECHQueryServerName = options.TLS.ECH.QueryServerName
		var echConfig []byte
		if len(options.TLS.ECH.Config) > 0 {
			echConfig = []byte(strings.Join(options.TLS.ECH.Config, "\n"))
		} else if options.TLS.ECH.ConfigPath != "" {
			content, err := filemanager.ReadFile(ctx, options.TLS.ECH.ConfigPath)
			if err != nil {
				return E.Cause(err, "read ECH config")
			}
			echConfig = content
		}
		if len(echConfig) > 0 {
			block, rest := pem.Decode(echConfig)
			if block == nil || block.Type != "ECH CONFIGS" || len(rest) > 0 {
				return E.New("invalid ECH configs pem")
			}
			clientOptions.ECHConfigList = block.Bytes
		}
	}
	return nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	leave, err := h.runtime.fence.Acquire()
	if err != nil {
		return err
	}
	err = func() error {
		defer leave()
		if h.clients.owner == h.runtime {
			return h.clients.start()
		}
		h.clients.startOnce.Do(func() { h.clients.startErr = h.clients.start() })
		return h.clients.startErr
	}()
	if err != nil {
		return errors.Join(err, h.runtime.close())
	}
	if !h.runtime.registered {
		scope.Add(h.runtime.close)
	}
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return outbound.DialRuntimeConn(ctx, h.runtime.source, func(ctx context.Context) (net.Conn, error) { return h.dialContextOwned(ctx, network, destination) })
}

func (h *Outbound) RuntimeFlowUsesResourceClosure() bool {
	// Native dial and DNS callbacks use the physical client's registered
	// fence. Only a fixed, captured DNS transport avoids late rule selection.
	return h.clients.fixedFlowDNS && len(h.Dependencies()) == 0
}

// PoolProbeNaiveEligible checks the physical proxy path of a graph-owned Naive
// outbound. Cronet sends the tunnel target as the remote CONNECT authority.
func (h *Outbound) PoolProbeNaiveEligible() bool {
	if h.runtime == nil || h.runtime.source == nil || !h.runtime.registered || h.clients == nil {
		return false
	}
	owner := h.clients.owner
	if owner == nil || owner.source == nil || !owner.registered {
		return false
	}
	options := &h.clients.options
	if h.server != nil {
		options = &h.server.options
	}
	if !options.ServerAddress.IsIP() || options.ECHEnabled || h.clients.poolProbeResolver == nil {
		return false
	}
	for header := range options.ExtraHeaders {
		// Extra headers are applied after Cronet's CONNECT controls.
		if strings.HasPrefix(header, "-") || strings.HasPrefix(header, ":") || strings.EqualFold(header, "Host") {
			return false
		}
	}
	resolveDialer, ok := options.Dialer.(interface{ Upstream() any })
	if !ok {
		return false
	}
	_, direct := resolveDialer.Upstream().(*dialer.DefaultDialer)
	return direct && h.clients.poolProbeResolver.PoolProbeResolverEligible()
}

func (h *Outbound) dialContextOwned(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		if h.server != nil {
			return h.server.DialContext(ctx, network, destination)
		}
		return h.clients.DialContext(ctx, network, destination)
	case N.NetworkUDP:
		if h.uotClient == nil {
			return nil, E.New("UDP is not supported unless UDP over TCP is enabled")
		}
		h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		return h.uotClient.DialContext(ctx, network, destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return outbound.ListenRuntimePacket(ctx, h.runtime.source, func(ctx context.Context) (net.PacketConn, error) { return h.listenPacketOwned(ctx, destination) })
}

func (h *Outbound) listenPacketOwned(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.uotClient == nil {
		return nil, E.New("UDP is not supported unless UDP over TCP is enabled")
	}
	return h.uotClient.ListenPacket(ctx, destination)
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	leave, err := h.clients.owner.fence.Acquire()
	if err != nil {
		return
	}
	defer leave()
	h.clients.closeAllConnections()
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	leave, err := h.clients.owner.fence.Acquire()
	if err != nil {
		return
	}
	defer leave()
	h.clients.setKeep(h.server, keep)
}

func (h *Outbound) RuntimeSharedConnectionOwner() (adapter.RuntimeResourceID, bool) {
	if h.clients.owner == h.runtime {
		return adapter.RuntimeResourceID{}, false
	}
	return h.clients.owner.source.ID(), true
}

func (h *Outbound) CloseIdleConnections() {
	leave, err := h.clients.owner.fence.Acquire()
	if err != nil {
		return
	}
	defer leave()
	h.clients.closeIdle()
}

func (h *Outbound) Client() *cronet.NaiveClient {
	// Native clients expose Engine and unmanaged entry points. Never export one
	// from a runtime-owned generation. Standalone test access remains compatible.
	if h.clients == nil || (h.runtime != nil && h.runtime.source != nil) {
		return nil
	}
	return h.clients.rawClient()
}

type naiveDialer struct {
	*cronet.NaiveClient
}

func (d *naiveDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(urltest.ErrProbeNotRun, err)
	}
	return d.NaiveClient.DialEarly(ctx, destination)
}

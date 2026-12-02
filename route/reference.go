package route

import (
	"context"
	"slices"
	"strconv"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

var _ adapter.LifecycleService = (*ReferenceManager)(nil)

type ReferenceManager struct {
	ctx                    context.Context
	logger                 log.ContextLogger
	rules                  []option.Rule
	dnsRules               []option.DNSRule
	staticOutbounds        []string
	staticTransports       []string
	domainResolvers        map[string]string
	subscriber             *observable.Subscriber[struct{}]
	pauseManager           pause.Manager
	devicePaused           atomic.Bool
	keepIdle               map[any]bool
	unreferencedTransports map[any]bool
}

func NewReferenceManager(ctx context.Context, logger log.ContextLogger, options option.Options) *ReferenceManager {
	staticOutbounds, staticTransports, domainResolvers := referenceRoots(options)
	var (
		rules    []option.Rule
		dnsRules []option.DNSRule
	)
	if options.Route != nil {
		rules = options.Route.Rules
	}
	if options.DNS != nil {
		dnsRules = options.DNS.Rules
	}
	return &ReferenceManager{
		ctx:              ctx,
		logger:           logger,
		rules:            rules,
		dnsRules:         dnsRules,
		staticOutbounds:  staticOutbounds,
		staticTransports: staticTransports,
		domainResolvers:  domainResolvers,
		pauseManager:     service.FromContext[pause.Manager](ctx),
	}
}

func referenceRoots(options option.Options) (staticOutbounds, staticTransports []string, domainResolvers map[string]string) {
	if options.NTP != nil && options.NTP.Enabled {
		staticOutbounds = append(staticOutbounds, options.NTP.Detour)
		staticTransports = append(staticTransports, domainResolverServer(options.NTP.DialerOptions))
	}
	domainResolvers = make(map[string]string)
	for i, outboundOptions := range options.Outbounds {
		dialerOptionsWrapper, isDialerOptionsWrapper := outboundOptions.Options.(option.DialerOptionsWrapper)
		if isDialerOptionsWrapper {
			tag := outboundOptions.Tag
			if tag == "" {
				tag = strconv.Itoa(i)
			}
			domainResolvers[tag] = domainResolverServer(dialerOptionsWrapper.TakeDialerOptions())
		}
	}
	for i, endpointOptions := range options.Endpoints {
		dialerOptionsWrapper, isDialerOptionsWrapper := endpointOptions.Options.(option.DialerOptionsWrapper)
		if isDialerOptionsWrapper {
			tag := endpointOptions.Tag
			if tag == "" {
				tag = strconv.Itoa(i)
			}
			domainResolvers[tag] = domainResolverServer(dialerOptionsWrapper.TakeDialerOptions())
		}
	}
	for _, inboundOptions := range options.Inbounds {
		hysteria2Options, isHysteria2 := inboundOptions.Options.(*option.Hysteria2InboundOptions)
		if isHysteria2 && hysteria2Options.Realm != nil && hysteria2Options.Realm.STUNDomainResolver != nil {
			staticTransports = append(staticTransports, hysteria2Options.Realm.STUNDomainResolver.Server)
		}
	}
	return
}

func domainResolverServer(dialerOptions option.DialerOptions) string {
	if dialerOptions.DomainResolver == nil {
		return ""
	}
	return dialerOptions.DomainResolver.Server
}

func (m *ReferenceManager) Name() string {
	return "reference manager"
}

func (m *ReferenceManager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStarted {
		return nil
	}
	m.subscriber = observable.NewSubscriber[struct{}](1)
	scope.Add(m.subscriber.Close)
	history := service.PtrFromContext[urltest.HistoryStorage](m.ctx)
	if history != nil {
		history.AddUpdateHook(m.subscriber)
	}
	clashMode := service.PtrFromContext[clashmode.Manager](m.ctx)
	if clashMode != nil {
		clashMode.AddUpdateHook(m.subscriber)
	}
	if m.pauseManager != nil {
		m.devicePaused.Store(m.pauseManager.IsDevicePaused())
	}
	m.update()
	go m.loop()
	if m.pauseManager != nil {
		pauseCallback := m.pauseManager.RegisterCallback(func(event int) {
			switch event {
			case pause.EventDevicePaused:
				m.devicePaused.Store(true)
			case pause.EventDeviceWake:
				m.devicePaused.Store(false)
			default:
				return
			}
			m.subscriber.Emit(struct{}{})
		})
		scope.Add(func() error {
			m.pauseManager.UnregisterCallback(pauseCallback)
			return nil
		})
	}
	return nil
}

func (m *ReferenceManager) loop() {
	subscription, done := m.subscriber.Subscription()
	for {
		select {
		case <-subscription:
		case <-done:
			return
		}
		m.update()
	}
}

func (m *ReferenceManager) update() {
	var mode string
	clashMode := service.PtrFromContext[clashmode.Manager](m.ctx)
	if clashMode != nil {
		mode = clashMode.Mode()
	}
	outboundManager := service.FromContext[adapter.OutboundManager](m.ctx)
	endpointManager := service.FromContext[adapter.EndpointManager](m.ctx)
	inboundManager := service.FromContext[adapter.InboundManager](m.ctx)
	serviceManager := service.FromContext[adapter.ServiceManager](m.ctx)
	transportManager := service.FromContext[adapter.DNSTransportManager](m.ctx)
	networkManager := service.FromContext[adapter.NetworkManager](m.ctx)
	httpClientManager := service.FromContext[adapter.HTTPClientManager](m.ctx)

	var certificateProviders []adapter.CertificateProviderService
	if certificates := service.FromContext[adapter.CertificateProviderManager](m.ctx); certificates != nil {
		certificateProviders = certificates.CertificateProviders()
	}
	m.updateInventory(referenceInventory{
		rules: m.rules, dnsRules: m.dnsRules,
		staticOutbounds: m.staticOutbounds, staticTransports: m.staticTransports,
		domainResolvers: m.domainResolvers, certificateProviders: certificateProviders,
		mode: mode, devicePaused: m.devicePaused.Load(),
		outbounds: outboundManager, endpoints: endpointManager,
		inbounds: inboundManager, services: serviceManager,
		transports: transportManager, network: networkManager,
		httpClient: httpClientManager, allowReset: true,
	})
}

// All objects in a connected inventory belong to one retained current graph.
// Only the runtime observer invokes this path for connected graphs, after its
// publication fence admits the complete census and all resulting idle effects.
type referenceInventory struct {
	rules                []option.Rule
	dnsRules             []option.DNSRule
	staticOutbounds      []string
	staticTransports     []string
	domainResolvers      map[string]string
	certificateProviders []adapter.CertificateProviderService
	mode                 string
	devicePaused         bool
	outbounds            adapter.OutboundManager
	endpoints            adapter.EndpointManager
	inbounds             adapter.InboundManager
	services             adapter.ServiceManager
	transports           adapter.DNSTransportManager
	network              adapter.NetworkManager
	httpClient           adapter.HTTPClientManager
	allowReset           bool
}

func (m *ReferenceManager) updateInventory(inventory referenceInventory) {
	outboundManager, endpointManager := inventory.outbounds, inventory.endpoints
	inboundManager, serviceManager := inventory.inbounds, inventory.services
	transportManager, networkManager := inventory.transports, inventory.network
	httpClientManager, mode := inventory.httpClient, inventory.mode
	transportQueue := slices.Clone(inventory.staticTransports)
	outboundQueue := slices.Clone(inventory.staticOutbounds)
	if !collectDNSRuleReferences(inventory.dnsRules, mode, &outboundQueue, &transportQueue) {
		defaultTransport := transportManager.Default()
		if defaultTransport != nil {
			transportQueue = append(transportQueue, defaultTransport.Tag())
		}
	}
	transportQueue = append(transportQueue, networkManager.DefaultOptions().DomainResolver)
	if !collectRuleReferences(inventory.rules, mode, &outboundQueue, &transportQueue) {
		defaultOutbound := outboundManager.Default()
		if defaultOutbound != nil {
			outboundQueue = append(outboundQueue, defaultOutbound.Tag())
		}
	}
	var onDemandEndpoints []adapter.OnDemandEndpoint
	for _, endpoint := range endpointManager.Endpoints() {
		onDemandEndpoint, isOnDemandEndpoint := endpoint.(adapter.OnDemandEndpoint)
		if isOnDemandEndpoint && onDemandEndpoint.OnDemand() {
			onDemandEndpoints = append(onDemandEndpoints, onDemandEndpoint)
			continue
		}
		outboundQueue = append(outboundQueue, endpoint.Tag())
	}
	appendReferences := func(object any) {
		if referrer, ok := object.(adapter.Referrer); ok {
			outbounds, servers := referrer.References()
			outboundQueue = append(outboundQueue, outbounds...)
			transportQueue = append(transportQueue, servers...)
		}
	}
	appendReferences(httpClientManager)
	for _, inbound := range inboundManager.Inbounds() {
		appendReferences(inbound)
	}
	for _, service := range serviceManager.Services() {
		appendReferences(service)
	}
	for _, provider := range inventory.certificateProviders {
		appendReferences(provider)
	}

	referencedTransports := make(map[string]bool)
	referencedOutbounds := make(map[string]bool)
	for len(transportQueue) > 0 || len(outboundQueue) > 0 {
		if len(transportQueue) > 0 {
			tag := transportQueue[0]
			transportQueue = transportQueue[1:]
			if tag == "" || referencedTransports[tag] {
				continue
			}
			transport, loaded := transportManager.Transport(tag)
			if !loaded {
				continue
			}
			referencedTransports[tag] = true
			transportQueue = append(transportQueue, transport.Dependencies()...)
			appendReferences(transport)
			continue
		}
		tag := outboundQueue[0]
		outboundQueue = outboundQueue[1:]
		if tag == "" || referencedOutbounds[tag] {
			continue
		}
		outbound, loaded := outboundManager.Outbound(tag)
		if !loaded {
			continue
		}
		referencedOutbounds[tag] = true
		transportQueue = append(transportQueue, inventory.domainResolvers[tag])
		outboundReferrer, isOutboundReferrer := outbound.(adapter.Referrer)
		if isOutboundReferrer {
			outbounds, dnsServers := outboundReferrer.References()
			outboundQueue = append(outboundQueue, outbounds...)
			transportQueue = append(transportQueue, dnsServers...)
		} else {
			outboundQueue = append(outboundQueue, outbound.Dependencies()...)
		}
	}

	devicePaused := inventory.devicePaused
	keepIdle := make(map[any]bool)
	// A shared client stays alive while any of its members keeps idle connections.
	for _, outbound := range outboundManager.Outbounds() {
		keeper, isKeeper := outbound.(adapter.IdleConnectionKeeper)
		if !isKeeper {
			continue
		}
		target := idleTarget{
			value:    outbound,
			keeper:   keeper,
			kind:     "outbound/",
			action:   "closing idle connections",
			typeName: outbound.Type(),
			tag:      outbound.Tag(),
			keep:     referencedOutbounds[outbound.Tag()],
		}
		m.applyKeepIdle(keepIdle, target)
	}
	for _, endpoint := range onDemandEndpoints {
		m.applyKeepIdle(keepIdle, idleTarget{
			value:        endpoint,
			keeper:       endpoint,
			kind:         "endpoint/",
			action:       "suspending",
			typeName:     endpoint.Type(),
			tag:          endpoint.Tag(),
			keep:         referencedOutbounds[endpoint.Tag()] && !devicePaused,
			devicePaused: devicePaused,
		})
	}
	unreferencedTransports := make(map[any]bool)
	for _, transport := range transportManager.Transports() {
		tag := transport.Tag()
		referenced := referencedTransports[tag]
		keeper, isKeeper := transport.(adapter.IdleConnectionKeeper)
		if isKeeper {
			m.applyKeepIdle(keepIdle, idleTarget{
				value:    transport,
				keeper:   keeper,
				kind:     "dns/",
				action:   "closing idle connections",
				typeName: transport.Type(),
				tag:      tag,
				keep:     referenced,
			})
			continue
		}
		if referenced {
			continue
		}
		unreferencedTransports[transport] = true
		if inventory.allowReset && m.unreferencedTransports != nil && !m.unreferencedTransports[transport] {
			m.logger.Debug("dns/", transport.Type(), "[", tag, "] is unreferenced, resetting")
			transport.Reset()
		}
	}
	m.keepIdle = keepIdle
	m.unreferencedTransports = unreferencedTransports
}

type idleKeeper interface {
	SetKeepIdleConnections(keep bool)
}

type idleTarget struct {
	value        any
	keeper       idleKeeper
	kind         string
	action       string
	typeName     string
	tag          string
	keep         bool
	devicePaused bool
}

func (m *ReferenceManager) applyKeepIdle(keepIdle map[any]bool, target idleTarget) {
	keepIdle[target.value] = target.keep
	previous, tracked := m.keepIdle[target.value]
	if tracked && previous == target.keep {
		return
	}
	if !target.keep {
		if target.devicePaused {
			m.logger.Debug(target.kind, target.typeName, "[", target.tag, "] device paused, ", target.action)
		} else {
			m.logger.Debug(target.kind, target.typeName, "[", target.tag, "] is unreferenced, ", target.action)
		}
	}
	target.keeper.SetKeepIdleConnections(target.keep)
}

func (m *ReferenceManager) CloseIdleConnections() {
	outboundManager := service.FromContext[adapter.OutboundManager](m.ctx)
	transportManager := service.FromContext[adapter.DNSTransportManager](m.ctx)
	closeOutboundIdleConnections(outboundManager.Outbounds())
	for _, transport := range transportManager.Transports() {
		keeper, isKeeper := transport.(adapter.IdleConnectionKeeper)
		if isKeeper {
			keeper.CloseIdleConnections()
		}
	}
}

func closeOutboundIdleConnections(outbounds []adapter.Outbound) {
	var seen map[adapter.RuntimeResourceID]bool
	for _, outbound := range outbounds {
		keeper, ok := outbound.(adapter.IdleConnectionKeeper)
		if !ok {
			continue
		}
		if member, ok := outbound.(adapter.RuntimeSharedConnectionOwner); ok {
			if owner, shared := member.RuntimeSharedConnectionOwner(); shared {
				if seen == nil {
					seen = make(map[adapter.RuntimeResourceID]bool)
				}
				if seen[owner] {
					continue
				}
				seen[owner] = true
			}
		}
		keeper.CloseIdleConnections()
	}
}

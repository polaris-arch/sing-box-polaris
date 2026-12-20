package ikev2

import (
	"context"
	"net/netip"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/lifecycle"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

var (
	_ adapter.IdleConnectionKeeper            = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithPreferredDomain = (*DNSTransport)(nil)
	_ adapter.DNSTransportWithConfiguration   = (*DNSTransport)(nil)
)

func RegisterDNSTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.IKEv2DNSServerOptions](registry, C.DNSTypeIKEv2, NewDNSTransport)
}

type DNSTransport struct {
	dnsLifecycle lifecycle.EndpointResolvers
	resource     adapter.RuntimeResourceSource

	dns.TransportAdapter
	logger                 logger.ContextLogger
	endpointTag            string
	acceptDefaultResolvers bool
	acceptSearchDomain     bool
	endpointManager        adapter.EndpointManager
	dialer                 N.Dialer
	updateAccess           sync.Mutex
	access                 sync.RWMutex
	closed                 bool
	resolvers              []adapter.DNSTransport
	defaultResolvers       []adapter.DNSTransport
	resolverScope          *adapter.Scope
	serverAddresses        []netip.Addr
	domains                []string
}

func NewDNSTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.IKEv2DNSServerOptions) (adapter.DNSTransport, error) {
	if options.Endpoint == "" {
		return nil, E.New("missing endpoint tag")
	}
	t := &DNSTransport{
		TransportAdapter:       dns.NewTransportAdapter(C.DNSTypeIKEv2, tag, nil),
		logger:                 logger,
		endpointTag:            options.Endpoint,
		acceptDefaultResolvers: options.AcceptDefaultResolvers,
		acceptSearchDomain:     options.AcceptSearchDomain,
		endpointManager:        service.FromContext[adapter.EndpointManager](ctx),
	}
	t.resource, _ = adapter.RuntimeResourceSourceFromContext(ctx)
	err := t.dnsLifecycle.Init(ctx, logger, t.snapshotResolvers, t.clearResolverSnapshot)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (t *DNSTransport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	done, err := t.dnsLifecycle.ReserveStart(scope)
	if err != nil {
		return err
	}
	defer done()
	if stage != adapter.StartStateInitialize {
		return nil
	}
	rawEndpoint, loaded := t.endpointManager.Get(t.endpointTag)
	if !loaded {
		return E.New("endpoint not found: ", t.endpointTag)
	}
	clientEndpoint, isClientEndpoint := rawEndpoint.(*ClientEndpoint)
	if !isClientEndpoint {
		return E.New("endpoint is not an IKEv2 client: ", t.endpointTag)
	}
	if t.resource != nil && clientEndpoint.RuntimeResourceID() != t.resource.ID() {
		return E.New("endpoint DNS callback requires the same runtime resource cohort")
	}
	if clientEndpoint.RuntimeClient != nil {
		t.dnsLifecycle.LinkProducer(clientEndpoint.LifetimeContext())
	}
	t.dialer = t.dnsLifecycle.SessionDialer(clientEndpoint, t.resource)
	err = clientEndpoint.installDNSTransport(t)
	if err != nil {
		return err
	}
	scope.Add(func() error {
		clientEndpoint.uninstallDNSTransport(t)
		return nil
	})
	return nil
}

func (t *DNSTransport) updateConfiguration(configuration ikev2.TunnelConfiguration) {
	done, ok := t.dnsLifecycle.ReserveProducer()
	if !ok {
		return
	}
	defer done()
	t.updateAccess.Lock()
	defer t.updateAccess.Unlock()
	t.access.RLock()
	closed := t.closed
	t.access.RUnlock()
	if closed {
		return
	}
	err := t.dnsLifecycle.WaitReady()
	if err != nil {
		return
	}
	resolverScope, err := t.dnsLifecycle.NewScope()
	if err != nil {
		return
	}
	resolvers := make([]adapter.DNSTransport, 0, len(configuration.DNS))
	for _, serverAddress := range configuration.DNS {
		resolver := transport.NewUDPRaw(
			t.logger,
			dns.NewTransportAdapter(C.DNSTypeUDP, t.Tag()+"/"+serverAddress.String(), nil),
			t.dialer,
			M.SocksaddrFrom(serverAddress, 53),
		)
		err = t.dnsLifecycle.StartResolver(resolver, resolverScope)
		if err != nil {
			t.dnsLifecycle.Retire(resolverScope)
			t.logger.Error(E.Cause(err, "start DNS resolver"))
			return
		}
		resolvers = append(resolvers, resolver)
	}
	domains := canonicalDomains(configuration.SplitDNSDomains)
	var defaultResolvers []adapter.DNSTransport
	if len(domains) == 0 {
		defaultResolvers = resolvers
	}
	t.access.Lock()
	oldResolverScope := t.resolverScope
	t.resolvers = resolvers
	t.defaultResolvers = defaultResolvers
	t.resolverScope = resolverScope
	t.serverAddresses = slices.Clone(configuration.DNS)
	t.domains = domains
	t.access.Unlock()
	if oldResolverScope != nil {
		t.dnsLifecycle.Retire(oldResolverScope)
	}
	t.logger.Info("updated ", len(resolvers), " DNS servers and ", len(domains), " DNS domains")
}

func (t *DNSTransport) References() ([]string, []string) {
	return []string{t.endpointTag}, nil
}

func (t *DNSTransport) Reset() {
	_, done, err := t.dnsLifecycle.Operation(context.Background(), t.resource)
	if err != nil {
		return
	}
	defer done()
	t.access.RLock()
	resolvers := t.resolvers
	t.access.RUnlock()
	for _, resolver := range resolvers {
		resolver.Reset()
	}
}

func (t *DNSTransport) ServerAddresses() []netip.Addr {
	_, done, err := t.dnsLifecycle.Operation(context.Background(), t.resource)
	if err != nil {
		return nil
	}
	defer done()
	t.access.RLock()
	defer t.access.RUnlock()
	return t.serverAddresses
}

func (t *DNSTransport) SearchDomains() []string {
	_, done, err := t.dnsLifecycle.Operation(context.Background(), t.resource)
	if err != nil {
		return nil
	}
	defer done()
	t.access.RLock()
	defer t.access.RUnlock()
	return t.domains
}

func (t *DNSTransport) PreferredDomain(domain string) bool {
	_, done, err := t.dnsLifecycle.Operation(context.Background(), t.resource)
	if err != nil {
		return false
	}
	defer done()
	canonicalDomain := mDNS.CanonicalName(domain)
	t.access.RLock()
	defer t.access.RUnlock()
	return slices.ContainsFunc(t.domains, func(splitDomain string) bool {
		return mDNS.IsSubDomain(splitDomain, canonicalDomain)
	})
}

func (t *DNSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	return transport.ExchangeSync(ctx, t, message)
}

func (t *DNSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	ctx, callback, release, err := t.dnsLifecycle.BeginExchange(ctx, t.resource, callback)
	if err != nil {
		callback(nil, err)
		return
	}
	defer release()
	var searchDomains []string
	if t.acceptSearchDomain {
		t.access.RLock()
		searchDomains = t.domains
		t.access.RUnlock()
	}
	transport.ExchangeWithSearchDomains(ctx, message, searchDomains, t.selectResolvers, callback)
}

func (t *DNSTransport) selectResolvers(name string, expanded bool) []adapter.DNSTransport {
	t.access.RLock()
	defer t.access.RUnlock()
	if slices.ContainsFunc(t.domains, func(splitDomain string) bool {
		return mDNS.IsSubDomain(splitDomain, name)
	}) {
		return t.resolvers
	}
	if !expanded && t.acceptDefaultResolvers {
		return t.defaultResolvers
	}
	return nil
}

func (t *DNSTransport) StopRuntimeProducers() { t.dnsLifecycle.StopRuntimeProducers() }

func (t *DNSTransport) StopRuntimeOperations() { t.dnsLifecycle.StopRuntimeOperations() }

func (t *DNSTransport) SetKeepIdleConnections(keep bool) {
	t.dnsLifecycle.SetKeepIdleConnections(keep)
}

func (t *DNSTransport) CloseIdleConnections() { t.dnsLifecycle.CloseIdleConnections() }

func (t *DNSTransport) snapshotResolvers() []adapter.DNSTransport {
	t.access.RLock()
	defer t.access.RUnlock()
	return t.resolvers
}

func (t *DNSTransport) clearResolverSnapshot() {
	t.access.Lock()
	t.closed = true
	t.resolvers = nil
	t.defaultResolvers = nil
	t.resolverScope = nil
	t.serverAddresses = nil
	t.domains = nil
	t.access.Unlock()
}

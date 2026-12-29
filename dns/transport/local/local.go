package local

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/lifecycle"
	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	"github.com/sagernet/sing-box/dns/transport/mdns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

func RegisterTransport(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.LocalDNSServerOptions](registry, C.DNSTypeLocal, NewTransport)
}

var (
	_ adapter.DNSTransport                    = (*Transport)(nil)
	_ adapter.DNSTransportWithPreferredDomain = (*Transport)(nil)
	_ adapter.DNSTransportWithConfiguration   = (*Transport)(nil)
	_ adapter.DNSTransportWithEnvironment     = (*Transport)(nil)
)

type Transport struct {
	work               lifecycle.Work
	runtimeResource    adapter.RuntimeResourceSource
	operationCtx       context.Context
	operationCancel    context.CancelFunc
	runtimeOnce        sync.Once
	startOnce          sync.Once
	startErr           error
	closeOnce          sync.Once
	closeErr           error
	constructionOwned  bool
	serverScopes       lifecycle.Scopes
	refresh            lifecycle.CoalescedRefresh
	producers          lifecycle.Work
	producerCtx        context.Context
	producerCancel     context.CancelFunc
	producersStopped   atomic.Bool
	runtimeStateAccess sync.Mutex
	dns.TransportAdapter
	ctx               context.Context
	logger            logger.ContextLogger
	preferredResolver *PreferredDomainResolver
	dialer            N.Dialer
	preferGo          bool
	physicalScopeOnly bool
	interfaceMonitor  tun.DefaultInterfaceMonitor
	networkManager    adapter.NetworkManager
	resolved          ResolvedResolver
	mdnsTransport     adapter.DNSTransport
	mdnsScope         *adapter.Scope
	configSource      *systemconfig.Source
	ruleMetadata      darwinRuleMetadata
	system            systemResolver
	serverSet         atomic.Pointer[localServerSet]
	serverSetAccess   sync.Mutex
	idleAccess        sync.Mutex
	idleDisabled      bool
}

var (
	// Configuration hooks are replaced by tests.
	closeConfigSource        = (*systemconfig.Source).Close
	loadRuleMetadata         = (*darwinRuleMetadata).configuration
	unknownRuleConfiguration = &systemconfig.Config{}
)

func NewTransport(ctx context.Context, logger log.ContextLogger, tag string, options option.LocalDNSServerOptions) (adapter.DNSTransport, error) {
	transportDialer, err := dns.NewLocalDialer(ctx, options)
	if err != nil {
		return nil, err
	}
	preferredResolver, err := NewPreferredDomainResolver(ctx, logger, options)
	if err != nil {
		return nil, err
	}
	configSource := systemconfig.NewSource(ctx)
	t := &Transport{
		TransportAdapter:  dns.NewTransportAdapterWithLocalOptions(C.DNSTypeLocal, tag, options),
		ctx:               ctx,
		logger:            logger,
		preferredResolver: preferredResolver,
		dialer:            transportDialer,
		preferGo:          options.PreferGo,
		configSource:      configSource,
	}
	if C.IsIos && !C.IsTvOS {
		platform := service.FromContext[adapter.PlatformInterface](ctx)
		t.physicalScopeOnly = platform != nil && platform.UnderNetworkExtension()
	}
	if manager := service.FromContext[adapter.NetworkManager](ctx); manager != nil {
		t.networkManager = manager
		t.interfaceMonitor = manager.InterfaceMonitor()
	}
	t.initRuntime()
	t.constructionOwned, err = lifecycle.ConstructionCleanup(ctx, t.close)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	t.initRuntime()
	t.startOnce.Do(func() {
		if !t.constructionOwned {
			_, t.startErr = lifecycle.ConstructionCleanup(adapter.ContextWithConstructionScope(context.Background(), scope), t.close)
		}
	})
	if t.startErr != nil {
		return t.startErr
	}
	done, ok := t.work.Reserve()
	if !ok {
		return lifecycle.ErrStopped
	}
	defer done()
	if scope.Context().Err() != nil {
		return scope.Context().Err()
	}
	t.preferredResolver.Start(stage)
	switch stage {
	case adapter.StartStateInitialize:
		if !t.preferGo && C.IsLinux && !C.IsAndroid {
			resolvedResolver, err := NewResolvedResolver(adapter.ContextWithRuntimeOwnership(t.operationCtx, t.ctx), t.logger)
			if err == nil {
				t.installResolved(resolvedResolver)
				err = resolvedResolver.Start()
				if err == nil {
					t.installResolved(resolvedResolver)
				} else {
					closeErr := resolvedResolver.Close()
					if closeErr != nil {
						return E.Errors(err, closeErr)
					}
					t.installResolved(nil)
					t.logger.Warn(E.Cause(err, "initialize resolved resolver"))
				}
			}
		}
	case adapter.StartStateStart:
		if !C.IsDarwin {
			t.mdnsTransport = mdns.NewRawTransport(t.TransportAdapter, t.operationCtx, t.logger)
			t.mdnsScope = adapter.NewScope(t.ctx, t.logger)
		}
		fallthrough
	default:
		if t.mdnsTransport != nil {
			err := t.mdnsTransport.Start(stage, t.mdnsScope)
			if err != nil {
				return err
			}
		}
	}
	if t.work.Sealed() {
		return lifecycle.ErrStopped
	}
	return scope.Context().Err()
}

func (t *Transport) Reset() {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return
	}
	defer done()
	serverSet := t.serverSet.Load()
	if serverSet != nil {
		for _, serverTransport := range serverSet.transports {
			serverTransport.Reset()
		}
	}
	t.system.reset()
	t.ruleMetadata.reset()
	t.configSource.Reset()
	if t.resolved != nil {
		t.resolved.Reset()
	}
	if t.mdnsTransport != nil {
		t.mdnsTransport.Reset()
	}
}

func (t *Transport) PreferredDomain(domain string) bool {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return false
	}
	defer done()
	return t.preferredResolver.PreferredDomain(domain)
}

func (t *Transport) useSystemResolver() bool {
	return C.IsDarwin && (!t.preferGo || C.IsIos || (t.interfaceMonitor != nil && len(t.interfaceMonitor.MyInterfaces()) > 0))
}

// The native query follows Apple's split DNS policy. Its rule metadata describes
// the selected physical interface, or the unscoped default when none is selected.
func (t *Transport) ruleConfiguration() (*systemconfig.Config, *control.Interface, bool) {
	if !t.useSystemResolver() {
		return t.configSource.Configuration(), nil, false
	}
	defaultInterface, scope := t.systemInterface()
	name := ""
	if defaultInterface != nil {
		if scope == 0 {
			return unknownRuleConfiguration, defaultInterface, true
		}
		name = defaultInterface.Name
		if t.networkManager != nil {
			iif := t.networkManager.DefaultNetworkInterface()
			if iif != nil && iif.Index == scope && iif.Name == name && (len(iif.DNSServers) > 0 || len(iif.DNSSearchDomains) > 0) {
				return interfaceDNSConfig(iif.DNSServers, iif.DNSSearchDomains, name), defaultInterface, true
			}
		}
	}
	// The App may install tunnel DNS on a physical service while a managed
	// TUN is active. Only an explicit host-supplied physical snapshot is usable then.
	if t.interfaceMonitor != nil && len(t.interfaceMonitor.MyInterfaces()) > 0 {
		return unknownRuleConfiguration, defaultInterface, true
	}
	return loadRuleMetadata(&t.ruleMetadata, name, scope, t.logger), defaultInterface, true
}

func interfaceDNSConfig(servers, search []string, name string) *systemconfig.Config {
	if len(servers) == 0 && len(search) == 0 {
		return unknownRuleConfiguration
	}
	config := new(systemconfig.Config)
	for _, server := range servers {
		addr, err := netip.ParseAddr(server)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() {
			if addr.Zone() != "" && addr.Zone() != name {
				continue
			}
			addr = addr.WithZone(name)
		}
		config.Servers = append(config.Servers, M.SocksaddrFrom(addr, 53))
	}
	config.RuleServersKnown = len(servers) != 0 && len(config.Servers) == len(servers)
	config.RuleSearchKnown = len(search) != 0
	for _, domain := range search {
		fqdn := mDNS.Fqdn(domain)
		_, valid := mDNS.IsDomainName(fqdn)
		config.RuleSearchKnown = config.RuleSearchKnown && valid && fqdn != "."
		if fqdn != "." {
			config.Search = append(config.Search, fqdn)
		}
	}
	if len(config.Servers) == 0 && len(config.Search) == 0 {
		return unknownRuleConfiguration
	}
	return config
}

func (t *Transport) systemInterface() (*control.Interface, int) {
	if t.interfaceMonitor == nil {
		return nil, 0
	}
	defaultInterface := t.interfaceMonitor.DefaultInterface()
	if defaultInterface != nil && !slices.Contains(t.interfaceMonitor.MyInterfaces(), defaultInterface.Name) {
		return defaultInterface, defaultInterface.Index
	}
	return defaultInterface, 0
}

func (t *Transport) ServerAddresses() []netip.Addr {
	addresses, _ := t.CanaryServerAddresses()
	return addresses
}

// CanaryServerAddresses reports whether native physical address evidence is incomplete.
func (t *Transport) CanaryServerAddresses() ([]netip.Addr, bool) {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil, t.useSystemResolver()
	}
	defer done()
	systemConfig, _, native := t.ruleConfiguration()
	if t.resolved != nil && systemConfig.SystemdResolved {
		return t.resolved.ServerAddresses(), false
	}
	return common.Map(systemConfig.Servers, func(it M.Socksaddr) netip.Addr {
		return it.Addr
	}), native && !systemConfig.RuleServersKnown
}

func (t *Transport) SearchDomains() []string {
	domains, _ := t.CanarySearchDomains()
	return domains
}

// CanarySearchDomains reports whether native physical search evidence is incomplete.
func (t *Transport) CanarySearchDomains() ([]string, bool) {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil, t.useSystemResolver()
	}
	defer done()
	systemConfig, _, native := t.ruleConfiguration()
	if t.resolved != nil && systemConfig.SystemdResolved {
		return t.resolved.SearchDomains(), false
	}
	return systemConfig.Search, native && !systemConfig.RuleSearchKnown
}

func (t *Transport) Environment() []string {
	t.initRuntime()
	_, done, err := t.work.Operation(context.Background(), t.runtimeResource)
	if err != nil {
		return nil
	}
	defer done()
	systemConfig, defaultInterface, native := t.ruleConfiguration()
	if native && len(systemConfig.Servers) == 0 && len(systemConfig.Search) == 0 {
		if defaultInterface == nil {
			return nil
		}
		return []string{defaultInterface.Name, strconv.Itoa(defaultInterface.Index)}
	}
	if defaultInterface != nil {
		return append([]string{defaultInterface.Name, strconv.Itoa(defaultInterface.Index)}, systemConfig.Signature()...)
	}
	if t.resolved != nil && systemConfig.SystemdResolved {
		return t.resolved.Environment()
	}
	return systemConfig.Signature()
}

func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	done := make(chan struct{})
	var (
		response *mDNS.Msg
		err      error
	)
	t.ExchangeAsync(ctx, message, func(callbackResponse *mDNS.Msg, callbackErr error) {
		response = callbackResponse
		err = callbackErr
		close(done)
	})
	<-done
	return response, err
}

func (t *Transport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	t.initRuntime()
	ctx, releaseCall, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		callback(nil, err)
		return
	}
	defer releaseCall()
	ctx, releaseCallback, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		callback(nil, err)
		return
	}
	ctx, unlink := lifecycle.LinkCancellation(ctx, t.operationCtx)
	originalCallback := callback
	var called atomic.Bool
	callback = func(response *mDNS.Msg, err error) {
		if !called.CompareAndSwap(false, true) {
			return
		}
		defer releaseCallback()
		defer unlink()
		originalCallback(response, err)
	}
	question := message.Question[0]
	response := t.preferredResolver.Lookup(message)
	if response != nil {
		callback(response, nil)
		return
	}
	if t.useSystemResolver() || C.IsDarwin && mdns.IsLocalDomain(question.Name) {
		t.systemExchangeAsync(ctx, message, callback)
		return
	}
	if mdns.IsLocalDomain(question.Name) {
		t.mdnsTransport.ExchangeAsync(ctx, message, callback)
		return
	}
	systemConfig := loadConfiguration(t.configSource)
	if t.resolved != nil && systemConfig.SystemdResolved {
		t.resolved.ExchangeAsync(ctx, message, callback)
		return
	}
	t.exchangeAsync(ctx, message, systemConfig, searchName(question.Name), callback)
}

func (t *Transport) initRuntime() {
	t.runtimeOnce.Do(func() {
		ctx := t.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		t.runtimeResource, _ = adapter.RuntimeResourceSourceFromContext(ctx)
		t.operationCtx, t.operationCancel = context.WithCancel(ctx)
		t.producerCtx, t.producerCancel = context.WithCancel(t.operationCtx)
	})
}

func (t *Transport) StopRuntimeProducers() {
	t.initRuntime()
	t.producers.Seal()
	t.producerCancel()
	t.producersStopped.Store(true)
	if set := t.serverSet.Load(); set != nil {
		for _, server := range set.transports {
			if producer, ok := server.(interface{ StopRuntimeProducers() }); ok {
				producer.StopRuntimeProducers()
			}
		}
	}
	t.runtimeStateAccess.Lock()
	resolved := t.resolved
	t.runtimeStateAccess.Unlock()
	if producer, ok := resolved.(interface{ StopRuntimeProducers() }); ok {
		producer.StopRuntimeProducers()
	}
}

func (t *Transport) StopRuntimeOperations() {
	t.initRuntime()
	t.work.Seal()
	t.operationCancel()
	t.system.stop()
	t.runtimeStateAccess.Lock()
	resolved := t.resolved
	t.runtimeStateAccess.Unlock()
	if stopper, ok := resolved.(interface{ StopRuntimeOperations() }); ok {
		stopper.StopRuntimeOperations()
	}
	t.StopRuntimeProducers()
	// Cancellation reaches admitted raw UDP/TCP requests through their caller
	// context. Socket cohorts are joined only after construction stacks finish.
}

func (t *Transport) close() error {
	t.closeOnce.Do(func() {
		t.StopRuntimeOperations()
		t.work.Wait()
		t.producers.Wait()
		t.closeErr = E.Errors(t.closeErr, lifecycle.Uncertain("local DNS rule metadata", t.ruleMetadata.close()))
		t.closeErr = E.Errors(t.closeErr, t.system.close())
		if t.resolved != nil {
			t.closeErr = E.Errors(t.closeErr, lifecycle.Uncertain("resolved resolver", t.resolved.Close()))
		}
		if t.mdnsScope != nil {
			t.closeErr = E.Errors(t.closeErr, lifecycle.Uncertain("local mDNS", t.mdnsScope.Close()))
		}
		t.closeErr = E.Errors(t.closeErr, t.serverScopes.Close())
		if t.configSource != nil {
			t.closeErr = E.Errors(t.closeErr, lifecycle.Uncertain("local configuration source", closeConfigSource(t.configSource)))
		}
		if t.preferredResolver != nil && t.preferredResolver.hosts != nil {
			t.closeErr = E.Errors(t.closeErr, t.preferredResolver.hosts.Close())
		}
	})
	return t.closeErr
}

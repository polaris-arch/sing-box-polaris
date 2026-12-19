package route

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/task"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

var _ adapter.Router = (*Router)(nil)

type Router struct {
	runtimePlatform               *RuntimePlatform
	runtimeLeaf                   bool
	runtimeRuleSetsExternal       bool
	immutableRuleSets             bool
	runtimePlatformScope          *adapter.Scope
	ctx                           context.Context
	logger                        log.ContextLogger
	inbound                       adapter.InboundManager
	outbound                      adapter.OutboundManager
	dns                           adapter.DNSRouter
	dnsTransport                  adapter.DNSTransportManager
	connection                    adapter.ConnectionManager
	network                       adapter.NetworkManager
	httpClientManager             adapter.HTTPClientManager
	rules                         []adapter.Rule
	staticFindProcessLevel        process.FindLevel
	processLookupDisabled         bool
	ruleSetFindProcessLevel       atomic.Uint32
	staticDNSProcessLevel         process.FindLevel
	ruleSetDNSProcessLevel        atomic.Uint32
	dnsRuleSetTags                map[string]bool
	hasProcessRoute               bool
	routeRuleSetTags              map[string]bool
	ruleSetProcessRoute           atomic.Bool
	ruleSetFindProcessLevelAccess sync.Mutex
	hasUpdatableRuleSet           bool
	needFindNeighbor              bool
	leaseFiles                    []string
	ruleSets                      []adapter.RuleSet
	ruleSetMap                    map[string]adapter.RuleSet
	ruleSetUpdater                *R.RuleSetUpdater
	processSearcher               process.Searcher
	processCache                  *freelru.Cache[processCacheKey, processCacheEntry]
	neighborResolver              adapter.NeighborResolver
	pauseManager                  pause.Manager
	trackers                      []adapter.ConnectionTracker
	platformInterface             adapter.PlatformInterface
}

func NewRouter(ctx context.Context, logFactory log.Factory, options option.RouteOptions, dnsOptions option.DNSOptions) *Router {
	platformInterface := service.FromContext[adapter.PlatformInterface](ctx)
	processLookupDisabled := process.LookupDisabled(ctx)
	findProcessLevel := configuredProcessFindLevel(options, dnsOptions)
	if findProcessLevel == process.FindLevelNone && C.IsAndroid && platformInterface != nil {
		findProcessLevel = process.FindLevelOwner
	}
	// Observing the process or matching it per DNS query must not retire
	// the underlying SOCKS target and discard replies still in flight.
	routeRuleSetTags := make(map[string]bool)
	hasProcessRoute := hasRule(options.Rules, func(rule option.DefaultRule) bool {
		for _, tag := range rule.RuleSet {
			routeRuleSetTags[tag] = true
		}
		return isProcessOwnerRule(rule) || isProcessPathRule(rule)
	})
	return &Router{
		ctx:                    ctx,
		logger:                 logFactory.NewLogger("router"),
		inbound:                service.FromContext[adapter.InboundManager](ctx),
		outbound:               service.FromContext[adapter.OutboundManager](ctx),
		dns:                    service.FromContext[adapter.DNSRouter](ctx),
		dnsTransport:           service.FromContext[adapter.DNSTransportManager](ctx),
		connection:             service.FromContext[adapter.ConnectionManager](ctx),
		network:                service.FromContext[adapter.NetworkManager](ctx),
		httpClientManager:      service.FromContext[adapter.HTTPClientManager](ctx),
		rules:                  make([]adapter.Rule, 0, len(options.Rules)),
		ruleSetMap:             make(map[string]adapter.RuleSet),
		staticFindProcessLevel: findProcessLevel,
		processLookupDisabled:  processLookupDisabled,
		staticDNSProcessLevel:  configuredProcessFindLevel(option.RouteOptions{FindProcess: options.FindProcess}, dnsOptions),
		dnsRuleSetTags:         RuntimeDNSRuleSetTags(dnsOptions.Rules),
		hasProcessRoute:        hasProcessRoute && !processLookupDisabled,
		routeRuleSetTags:       routeRuleSetTags,
		needFindNeighbor:       hasRule(options.Rules, isNeighborRule) || hasDNSRule(dnsOptions.Rules, isNeighborDNSRule) || hasLocalNeighborDNSServer(dnsOptions.Servers) || options.FindNeighbor,
		leaseFiles:             options.DHCPLeaseFiles,
		pauseManager:           service.FromContext[pause.Manager](ctx),
		platformInterface:      platformInterface,
	}
}

func (r *Router) Initialize(rules []option.Rule, ruleSets []option.RuleSet) error {
	for i, options := range rules {
		err := R.ValidateNoNestedRuleActions(options)
		if err != nil {
			return E.Cause(err, "parse rule[", i, "]")
		}
		rule, err := R.NewRule(r.ctx, r.logger, options, true)
		if err != nil {
			return E.Cause(err, "parse rule[", i, "]")
		}
		r.rules = append(r.rules, rule)
		if r.runtimeRuleSetsExternal {
			adapter.DeferConstructionCleanup(r.ctx, rule.Close)
		}
	}
	for i, options := range ruleSets {
		for _, tag := range options.Tag {
			if _, exists := r.ruleSetMap[tag]; exists {
				return E.New("duplicate rule-set tag: ", tag)
			}
			ruleSet, err := R.NewRuleSet(r.ctx, r.logger, tag, options)
			if err != nil {
				return E.Cause(err, "parse rule-set[", i, "]")
			}
			r.ruleSets = append(r.ruleSets, ruleSet)
			r.ruleSetMap[tag] = ruleSet
			if options.Type != C.RuleSetTypeInline {
				r.hasUpdatableRuleSet = true
			}
		}
	}
	return nil
}

func (r *Router) ValidateRuleActions() error {
	for i, rule := range r.rules {
		var outboundTag, serverTag string
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			outboundTag = action.Outbound
		case *R.RuleActionBypass:
			outboundTag = action.Outbound
		case *R.RuleActionResolve:
			serverTag = action.Server
		}
		if outboundTag != "" {
			if _, loaded := r.outbound.Outbound(outboundTag); !loaded {
				return E.New("rule[", i, "]: outbound not found: ", outboundTag)
			}
		}
		if serverTag != "" {
			if _, loaded := r.dnsTransport.Transport(serverTag); !loaded {
				return E.New("rule[", i, "]: DNS server not found: ", serverTag)
			}
		}
	}
	return nil
}

func (r *Router) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	monitor := taskmonitor.New(r.logger, C.StartTimeout)
	platformScope := scope
	if r.runtimePlatformScope != nil {
		platformScope = r.runtimePlatformScope
	}
	switch stage {
	case adapter.StartStateInitialize:
		for _, ruleSet := range r.ruleSets {
			if !r.runtimeRuleSetsExternal {
				scope.Add(ruleSet.Close)
			}
		}
		if r.runtimeLeaf && r.runtimePlatform != nil {
			r.neighborResolver = r.runtimePlatform.NeighborResolver()
			if r.needFindNeighbor && r.neighborResolver == nil {
				return os.ErrInvalid
			}
		}
		if r.needFindNeighbor && !r.runtimeLeaf {
			if r.platformInterface != nil && r.platformInterface.UsePlatformNeighborResolver() {
				monitor.Start("initialize neighbor resolver")
				resolver := newPlatformNeighborResolver(r.logger, r.platformInterface)
				err := resolver.Start()
				monitor.Finish()
				if err != nil {
					r.logger.Error(E.Cause(err, "start neighbor resolver"))
				} else {
					r.neighborResolver = resolver
					platformScope.Add(resolver.Close)
				}
			} else {
				monitor.Start("initialize neighbor resolver")
				resolver, err := newNeighborResolver(r.logger, r.leaseFiles)
				monitor.Finish()
				if err != nil {
					if err != os.ErrInvalid {
						r.logger.Error(E.Cause(err, "create neighbor resolver"))
					}
				} else {
					err = resolver.Start()
					if err != nil {
						r.logger.Error(E.Cause(err, "start neighbor resolver"))
					} else {
						r.neighborResolver = resolver
						platformScope.Add(resolver.Close)
					}
				}
			}
		}
	case adapter.StartStateStart:
		var startContext *adapter.HTTPStartContext
		if len(r.ruleSets) > 0 && !r.runtimeRuleSetsExternal {
			monitor.Start("initialize rule-set")
			startContext = adapter.NewHTTPStartContext()
			var ruleSetStartGroup task.Group
			for i, ruleSet := range r.ruleSets {
				ruleSetInPlace := ruleSet
				ruleSetStartGroup.Append0(func(ctx context.Context) error {
					err := ruleSetInPlace.StartContext(ctx, startContext)
					if err != nil {
						return E.Cause(err, "initialize rule-set[", i, "]")
					}
					return nil
				})
			}
			if C.IsIos {
				ruleSetStartGroup.Concurrency(1)
			} else {
				ruleSetStartGroup.Concurrency(5)
			}
			ruleSetStartGroup.FastFail()
			err := ruleSetStartGroup.Run(r.ctx)
			monitor.Finish()
			if err != nil {
				return err
			}
			if C.IsIos {
				debug.FreeOSMemory()
			}
		}
		if startContext != nil {
			startContext.Close()
		}
		if !r.immutableRuleSets {
			r.ruleSetUpdater = R.NewRuleSetUpdater(r.ctx, r.ruleSets)
		}
		if r.ruleSetUpdater != nil {
			scope.Add(r.ruleSetUpdater.Close)
		}
		if !r.runtimeLeaf {
			r.network.Initialize(r.ruleSets)
		}
		if !r.immutableRuleSets {
			for _, ruleSet := range r.ruleSets {
				callback := ruleSet.RegisterCallback(func(adapter.RuleSet) { r.updateRuleSetFindProcessLevel() })
				scope.Add(func() error { ruleSet.UnregisterCallback(callback); return nil })
			}
		}
		r.updateRuleSetFindProcessLevel()
		// PacketTunnel cannot identify the process behind a packet.
		if !C.IsIos && !r.processLookupDisabled && (r.NeedFindProcess() || r.hasUpdatableRuleSet && !r.immutableRuleSets) && r.processSearcher == nil {
			// A candidate may provision its first process rule privately. Borrowed
			// stable searchers are never replaced or registered for leaf cleanup.
			ownerScope := platformScope
			if r.runtimeLeaf {
				ownerScope = scope
			}
			monitor.Start("initialize process searcher")
			err := r.initializeProcessSearcher(ownerScope, process.NewSearcher)
			monitor.Finish()
			if err != nil {
				if r.runtimeLeaf {
					return E.Cause(err, "initialize runtime process searcher")
				}
				if err != os.ErrInvalid {
					r.logger.Warn(E.Cause(err, "create process searcher"))
				}
			}
		}
		for i, rule := range r.rules {
			if !r.runtimeRuleSetsExternal {
				scope.Add(rule.Close)
			}
			monitor.Start("initialize rule[", i, "]")
			err := rule.Start()
			monitor.Finish()
			if err != nil {
				return E.Cause(err, "initialize rule[", i, "]")
			}
		}
	case adapter.StartStatePostStart:
		if r.ruleSetUpdater != nil {
			r.ruleSetUpdater.Start()
		}
		return nil
	case adapter.StartStateStarted:
		for _, ruleSet := range r.ruleSets {
			if !r.runtimeRuleSetsExternal {
				ruleSet.Cleanup()
			}
		}
		if !r.runtimeLeaf {
			runtime.GC()
		}
	}
	return nil
}

func (r *Router) RuleSet(tag string) (adapter.RuleSet, bool) {
	ruleSet, loaded := r.ruleSetMap[tag]
	return ruleSet, loaded
}

func (r *Router) Rules() []adapter.Rule {
	return r.rules
}

func (r *Router) AppendTracker(tracker adapter.ConnectionTracker) {
	r.trackers = append(r.trackers, tracker)
}

func (r *Router) NeedFindProcess() bool {
	return r.findProcessLevel(false) != process.FindLevelNone
}

func (r *Router) findProcessLevel(dnsQuery bool) process.FindLevel {
	if C.IsIos || r.processLookupDisabled {
		return process.FindLevelNone
	}
	// A hijacked DNS query can recheck the socket independently of
	// its carrier. Route-only conditions have already run at admission.
	if dnsQuery && r.recheckSocketOwner(true) {
		return max(r.staticDNSProcessLevel, process.FindLevel(r.ruleSetDNSProcessLevel.Load()))
	}
	return max(r.staticFindProcessLevel, process.FindLevel(r.ruleSetFindProcessLevel.Load()))
}

func (r *Router) updateRuleSetFindProcessLevel() {
	if r.processLookupDisabled {
		return
	}
	r.ruleSetFindProcessLevelAccess.Lock()
	defer r.ruleSetFindProcessLevelAccess.Unlock()
	var level, dnsLevel process.FindLevel
	var processRoute bool
	for _, ruleSet := range r.ruleSets {
		metadata := ruleSet.Metadata()
		var required process.FindLevel
		if metadata.ContainsProcessPathRule {
			required = process.FindLevelPath
		} else if metadata.ContainsProcessOwnerRule {
			required = process.FindLevelOwner
		} else {
			continue
		}
		level = max(level, required)
		processRoute = processRoute || r.routeRuleSetTags[ruleSet.Name()]
		if r.dnsRuleSetTags[ruleSet.Name()] {
			dnsLevel = max(dnsLevel, required)
		}
	}
	r.ruleSetFindProcessLevel.Store(uint32(level))
	r.ruleSetDNSProcessLevel.Store(uint32(dnsLevel))
	r.ruleSetProcessRoute.Store(processRoute)
}

func (r *Router) NeedFindNeighbor() bool {
	return r.needFindNeighbor
}

func (r *Router) NeighborResolver() adapter.NeighborResolver {
	return r.neighborResolver
}

func (r *Router) ResetNetwork() {
	r.httpClientManager.ResetNetwork()
	// This graph's manager: a reused DNS leaf's may predate late-bound transports.
	for _, transport := range r.dnsTransport.Transports() {
		transport.Reset()
	}
	if r.processCache != nil {
		r.processCache.Purge()
	}
	if r.processSearcher != nil {
		r.processSearcher.ResetCache()
	}
}

// initializeProcessSearcher installs a graph-private owner when no stable searcher
// was borrowed. The caller's scope outlives all admitted routing operations.
// The factory argument allows failure/ownership fixtures without native queries.
func (r *Router) initializeProcessSearcher(scope *adapter.Scope, create func(process.Config) (process.Searcher, error)) error {
	if r.processSearcher != nil {
		return nil
	}
	var searcher process.Searcher
	if r.platformInterface != nil && r.platformInterface.UsePlatformConnectionOwnerFinder() {
		searcher = newPlatformSearcher(r.platformInterface)
	} else {
		config := process.Config{Logger: r.logger}
		if r.network != nil {
			config.PackageManager = r.network.PackageManager()
		}
		var err error
		searcher, err = create(config)
		if err != nil {
			return err
		}
	}
	scope.Add(searcher.Close)
	processCache := common.Must1(freelru.New[processCacheKey, processCacheEntry](256, maphash.NewHasher[processCacheKey]().Hash32, true))
	processCache.SetLifetime(200 * time.Millisecond)
	r.processSearcher = searcher
	r.processCache = processCache
	return nil
}

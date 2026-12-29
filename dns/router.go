package dns

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-box/service/powerreport"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"golang.org/x/crypto/cryptobyte"
)

var (
	_ adapter.DNSRouter                 = (*Router)(nil)
	_ adapter.DNSRuleSetUpdateValidator = (*Router)(nil)

	errDNSLookupEmpty = errors.New("empty result")
)

type Router struct {
	ctx                   context.Context
	runtimeResource       adapter.RuntimeResourceSource
	admission             adapter.RuntimeAdmission
	logger                logger.ContextLogger
	transport             adapter.DNSTransportManager
	outbound              adapter.OutboundManager
	powerManager          *powerreport.Manager
	client                adapter.DNSClient
	encryptedDNS          encryptedDNSState
	declaredRules         []option.DNSRule // Visible to dialers before rule-set registration.
	rawRules              []option.DNSRule
	rules                 []adapter.DNSRule
	defaultDomainStrategy C.DomainStrategy
	proxyIPv4Only         bool
	dnsReverseMapping     *freelru.Cache[netip.Addr, string]
	dnsECHPublicNames     *freelru.Cache[string, string]
	platformInterface     adapter.PlatformInterface
	legacyDNSMode         bool
	rulesAccess           sync.RWMutex
	started               bool
	closing               bool
	policyConfigIdentity  string
}

func NewRouter(ctx context.Context, logFactory log.Factory, options option.DNSOptions) (*Router, error) {
	return newRouter(ctx, logFactory, options, nil)
}

func newRouter(ctx context.Context, logFactory log.Factory, options option.DNSOptions, explicitDependencies *RouterClientDependencies) (*Router, error) {
	if err := options.ValidateOptimisticCache(); err != nil {
		return nil, err
	}
	runtimeResource, _ := adapter.RuntimeResourceSourceFromContext(ctx)
	router := &Router{
		runtimeResource:       runtimeResource,
		ctx:                   ctx,
		logger:                logFactory.NewLogger("dns"),
		transport:             service.FromContext[adapter.DNSTransportManager](ctx),
		outbound:              service.FromContext[adapter.OutboundManager](ctx),
		powerManager:          service.FromContext[*powerreport.Manager](ctx),
		declaredRules:         slices.Clone(options.Rules),
		rules:                 make([]adapter.DNSRule, 0, len(options.Rules)),
		defaultDomainStrategy: C.DomainStrategy(options.Strategy),
		proxyIPv4Only:         options.ProxyIPv4Only,
	}
	encodedPolicyConfig, err := json.Marshal(struct {
		Servers               []option.DNSServerOptions
		DefaultDomainStrategy C.DomainStrategy
	}{options.Servers, router.defaultDomainStrategy})
	if err != nil {
		return nil, err
	}
	router.policyConfigIdentity = string(encodedPolicyConfig)
	if options.DNSClientOptions.IndependentCache {
		deprecated.Report(ctx, deprecated.OptionIndependentDNSCache)
	}
	var optimisticTimeout time.Duration
	optimisticOptions := common.PtrValueOrDefault(options.DNSClientOptions.Optimistic)
	if optimisticOptions.Enabled {
		optimisticTimeout = time.Duration(optimisticOptions.Timeout)
		if optimisticTimeout == 0 {
			optimisticTimeout = 3 * 24 * time.Hour
		}
	}
	var rdrcProvider func() adapter.RDRCStore
	var dnsCacheProvider func() adapter.DNSCacheStore
	if explicitDependencies == nil {
		rdrcProvider = func() adapter.RDRCStore {
			cacheFile := service.FromContext[adapter.CacheFile](ctx)
			if cacheFile == nil {
				return nil
			}
			if !cacheFile.StoreRDRC() {
				return nil
			}
			return cacheFile
		}
		dnsCacheProvider = func() adapter.DNSCacheStore {
			cacheFile := service.FromContext[adapter.CacheFile](ctx)
			if cacheFile == nil {
				return nil
			}
			if !cacheFile.StoreDNS() {
				return nil
			}
			cacheFile.SetDisableExpire(options.DNSClientOptions.DisableExpire)
			cacheFile.SetOptimisticTimeout(optimisticTimeout)
			return cacheFile
		}
	} else {
		// Bind store values, never an ambient registry lookup. Nil means private
		// memory DNS cache / disabled RDRC, including when CacheFile exists.
		if store := explicitDependencies.RDRC; store != nil {
			rdrcProvider = func() adapter.RDRCStore { return store }
		}
		if store := explicitDependencies.DNSCache; store != nil {
			dnsCacheProvider = func() adapter.DNSCacheStore { return store }
		}
		router.admission = explicitDependencies.Admission
	}
	router.client = NewClient(ClientOptions{
		Context:           ctx,
		Timeout:           time.Duration(options.DNSClientOptions.Timeout),
		DisableCache:      options.DNSClientOptions.DisableCache,
		DisableExpire:     options.DNSClientOptions.DisableExpire,
		OptimisticTimeout: optimisticTimeout,
		CacheCapacity:     options.DNSClientOptions.CacheCapacity,
		ClientSubnet:      options.DNSClientOptions.ClientSubnet.Build(netip.Prefix{}),
		RDRC:              rdrcProvider,
		DNSCache:          dnsCacheProvider,
		Logger:            router.logger,
	})
	if options.ReverseMapping {
		router.dnsReverseMapping = common.Must1(freelru.New[netip.Addr, string](1024, maphash.NewHasher[netip.Addr]().Hash32, true))
	}
	if options.ReverseMapping || slices.ContainsFunc(options.Servers, func(it option.DNSServerOptions) bool {
		return it.Type == C.DNSTypeFakeIP
	}) {
		router.dnsECHPublicNames = common.Must1(freelru.New[string, string](1024, maphash.NewHasher[string]().Hash32, true))
	}
	return router, nil
}

func (r *Router) Initialize(rules []option.DNSRule) error {
	if r.declaredRules != nil {
		r.rawRules = r.declaredRules
		r.declaredRules = nil
	}
	r.rawRules = append(r.rawRules[:0], rules...)
	newRules, _, _, err := r.buildRules(false)
	if err != nil {
		return err
	}
	closeRules(newRules)
	return nil
}

func (r *Router) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	monitor := taskmonitor.New(r.logger, C.StartTimeout)
	switch stage {
	case adapter.StartStateStart:
		scope.Add(func() error {
			r.rulesAccess.Lock()
			r.closing = true
			runtimeRules := r.rules
			r.rules = nil
			r.rulesAccess.Unlock()
			closeRules(runtimeRules)
			return nil
		})
		monitor.Start("initialize DNS client")
		r.client.Start()
		monitor.Finish()

		monitor.Start("initialize DNS rules")
		newRules, legacyDNSMode, modeFlags, err := r.buildRules(true)
		monitor.Finish()
		if err != nil {
			return err
		}
		r.rulesAccess.Lock()
		if r.closing {
			r.rulesAccess.Unlock()
			closeRules(newRules)
			return nil
		}
		r.rules = newRules
		r.legacyDNSMode = legacyDNSMode
		r.started = true
		r.rulesAccess.Unlock()
		if legacyDNSMode && common.Any(newRules, func(rule adapter.DNSRule) bool { return rule.WithAddressLimit() }) {
			deprecated.Report(r.ctx, deprecated.OptionLegacyDNSAddressFilter)
		}
		if legacyDNSMode && modeFlags.neededFromStrategy {
			deprecated.Report(r.ctx, deprecated.OptionLegacyDNSRuleStrategy)
		}
	}
	return nil
}

func (r *Router) buildRules(startRules bool) ([]adapter.DNSRule, bool, dnsRuleModeFlags, error) {
	if err := r.validateDNSPolicies(); err != nil {
		return nil, false, dnsRuleModeFlags{}, err
	}
	for i, ruleOptions := range r.rawRules {
		err := R.ValidateNoNestedDNSRuleActions(ruleOptions)
		if err != nil {
			return nil, false, dnsRuleModeFlags{}, E.Cause(err, "parse dns rule[", i, "]")
		}
	}
	router := service.FromContext[adapter.Router](r.ctx)
	legacyDNSMode, modeFlags, err := resolveLegacyDNSMode(router, unscopedDNSRules(r.rawRules), nil)
	if err != nil {
		return nil, false, dnsRuleModeFlags{}, err
	}
	if !legacyDNSMode {
		var validationWarnings []string
		validationWarnings, err = validateLegacyDNSModeDisabledRules(router, unscopedDNSRules(r.rawRules), nil)
		if err != nil {
			return nil, false, dnsRuleModeFlags{}, err
		}
		for _, warning := range validationWarnings {
			r.logger.Warn(warning)
		}
	}
	err = validateRuleActionServers(r.rawRules, r.transport)
	if err != nil {
		return nil, false, dnsRuleModeFlags{}, err
	}
	newRules := make([]adapter.DNSRule, 0, len(r.rawRules))
	for i, ruleOptions := range r.rawRules {
		var dnsRule adapter.DNSRule
		dnsRule, err = R.NewDNSRule(r.ctx, r.logger, ruleOptions, true, legacyDNSMode && dnsPolicyID(ruleOptions) == "")
		if err != nil {
			closeRules(newRules)
			return nil, false, dnsRuleModeFlags{}, E.Cause(err, "parse dns rule[", i, "]")
		}
		newRules = append(newRules, dnsRule)
	}
	if startRules {
		for i, rule := range newRules {
			err = rule.Start()
			if err != nil {
				closeRules(newRules)
				return nil, false, dnsRuleModeFlags{}, E.Cause(err, "initialize DNS rule[", i, "]")
			}
		}
	}
	return newRules, legacyDNSMode, modeFlags, nil
}

func closeRules(rules []adapter.DNSRule) {
	for _, rule := range rules {
		_ = rule.Close()
	}
}

func (r *Router) ValidateRuleSetMetadataUpdate(tag string, metadata adapter.RuleSetMetadata) error {
	if len(r.rawRules) == 0 {
		return nil
	}
	router := service.FromContext[adapter.Router](r.ctx)
	if router == nil {
		return E.New("router service not found")
	}
	overrides := map[string]adapter.RuleSetMetadata{
		tag: metadata,
	}
	r.rulesAccess.RLock()
	started := r.started
	legacyDNSMode := r.legacyDNSMode
	closing := r.closing
	r.rulesAccess.RUnlock()
	if closing {
		return nil
	}
	if !started {
		candidateLegacyDNSMode, _, err := resolveLegacyDNSMode(router, unscopedDNSRules(r.rawRules), overrides)
		if err != nil {
			return err
		}
		if !candidateLegacyDNSMode {
			_, err = validateLegacyDNSModeDisabledRules(router, unscopedDNSRules(r.rawRules), overrides)
			return err
		}
		return nil
	}
	candidateLegacyDNSMode, flags, err := resolveLegacyDNSMode(router, unscopedDNSRules(r.rawRules), overrides)
	if err != nil {
		return err
	}
	if legacyDNSMode {
		if !candidateLegacyDNSMode && flags.disabled {
			_, err = validateLegacyDNSModeDisabledRules(router, unscopedDNSRules(r.rawRules), overrides)
			if err != nil {
				return err
			}
			return E.New(deprecated.OptionLegacyDNSAddressFilter.MessageWithLink())
		}
		return nil
	}
	if candidateLegacyDNSMode {
		return E.New(deprecated.OptionLegacyDNSAddressFilter.MessageWithLink())
	}
	_, err = validateLegacyDNSModeDisabledRules(router, unscopedDNSRules(r.rawRules), overrides)
	return err
}

func (r *Router) matchDNS(ctx context.Context, rules []adapter.DNSRule, allowFakeIP bool, ruleIndex int, isAddressQuery bool, options *adapter.DNSQueryOptions) (adapter.DNSTransport, adapter.DNSRule, int) {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		panic("no context")
	}
	var currentRuleIndex int
	if ruleIndex != -1 {
		currentRuleIndex = ruleIndex + 1
	}
	for ; currentRuleIndex < len(rules); currentRuleIndex++ {
		currentRule := rules[currentRuleIndex]
		if currentRule.WithAddressLimit() && !isAddressQuery {
			continue
		}
		metadata.ResetRuleCache()
		metadata.DestinationAddressMatchFromResponse = false
		if currentRule.LegacyPreMatch(metadata) {
			// Only a route can recheck a provisional match against the response.
			// A missing owner cannot justify taking an immediate action.
			if metadata.OwnerPredicateUnknown && metadata.DeferredIPCIDRMatchGroups != 0 {
				if _, route := currentRule.Action().(*R.RuleActionDNSRoute); !route {
					continue
				}
			}
			if ruleDescription := currentRule.String(); ruleDescription != "" {
				r.logger.DebugContext(ctx, "match[", currentRuleIndex, "] ", currentRule, " => ", currentRule.Action())
			} else {
				r.logger.DebugContext(ctx, "match[", currentRuleIndex, "] => ", currentRule.Action())
			}
			switch action := currentRule.Action().(type) {
			case *R.RuleActionDNSRoute:
				transport, loaded := r.transports(ctx).Transport(action.Server)
				if !loaded {
					r.logger.ErrorContext(ctx, "transport not found: ", action.Server)
					continue
				}
				isFakeIP := transport.Type() == C.DNSTypeFakeIP
				if isFakeIP && !allowFakeIP {
					continue
				}
				if action.Strategy != C.DomainStrategyAsIS {
					options.Strategy = action.Strategy
				}
				if isFakeIP || action.DisableCache {
					options.DisableCache = true
				}
				if action.RewriteTTL != nil {
					options.RewriteTTL = action.RewriteTTL
				}
				if action.Timeout > 0 {
					options.Timeout = action.Timeout
				}
				if action.ClientSubnet.IsValid() {
					options.ClientSubnet = action.ClientSubnet
					options.RemoveClientSubnet = false
				}
				if action.RemoveClientSubnet {
					options.ClientSubnet = netip.Prefix{}
					options.RemoveClientSubnet = true
				}
				return transport, currentRule, currentRuleIndex
			case *R.RuleActionDNSRouteOptions:
				if action.Strategy != C.DomainStrategyAsIS {
					options.Strategy = action.Strategy
				}
				if action.DisableCache {
					options.DisableCache = true
				}
				if action.RewriteTTL != nil {
					options.RewriteTTL = action.RewriteTTL
				}
				if action.Timeout > 0 {
					options.Timeout = action.Timeout
				}
				if action.ClientSubnet.IsValid() {
					options.ClientSubnet = action.ClientSubnet
					options.RemoveClientSubnet = false
				}
				if action.RemoveClientSubnet {
					options.ClientSubnet = netip.Prefix{}
					options.RemoveClientSubnet = true
				}
			case *R.RuleActionReject:
				return nil, currentRule, currentRuleIndex
			case *R.RuleActionPredefined:
				return nil, currentRule, currentRuleIndex
			}
		}
	}
	transport := r.transports(ctx).Default()
	return transport, nil, -1
}

func (r *Router) applyDNSRouteOptions(options *adapter.DNSQueryOptions, routeOptions R.RuleActionDNSRouteOptions) {
	// Strategy is intentionally skipped here. A non-default DNS rule action strategy
	// forces legacy mode via resolveLegacyDNSMode, so this path is only reachable
	// when strategy remains at its default value.
	if routeOptions.DisableCache {
		options.DisableCache = true
	}
	if routeOptions.DisableOptimisticCache {
		options.DisableOptimisticCache = true
	}
	if routeOptions.RewriteTTL != nil {
		options.RewriteTTL = routeOptions.RewriteTTL
	}
	if routeOptions.Timeout > 0 {
		options.Timeout = routeOptions.Timeout
	}
	if routeOptions.ClientSubnet.IsValid() {
		options.ClientSubnet = routeOptions.ClientSubnet
		options.RemoveClientSubnet = false
	}
	if routeOptions.RemoveClientSubnet {
		options.ClientSubnet = netip.Prefix{}
		options.RemoveClientSubnet = true
	}
}

type dnsRouteStatus uint8

const (
	dnsRouteStatusMissing dnsRouteStatus = iota
	dnsRouteStatusSkipped
	dnsRouteStatusResolved
)

func (r *Router) resolveDNSRoute(ctx context.Context, server string, routeOptions R.RuleActionDNSRouteOptions, allowFakeIP bool, options *adapter.DNSQueryOptions) (adapter.DNSTransport, dnsRouteStatus) {
	transport, loaded := r.transports(ctx).Transport(server)
	if !loaded {
		return nil, dnsRouteStatusMissing
	}
	isFakeIP := transport.Type() == C.DNSTypeFakeIP
	if isFakeIP && !allowFakeIP {
		return transport, dnsRouteStatusSkipped
	}
	r.applyDNSRouteOptions(options, routeOptions)
	if isFakeIP {
		options.DisableCache = true
	}
	return transport, dnsRouteStatusResolved
}

func (r *Router) logRuleMatch(ctx context.Context, ruleIndex int, currentRule adapter.DNSRule) {
	if ruleDescription := currentRule.String(); ruleDescription != "" {
		r.logger.DebugContext(ctx, "match[", ruleIndex, "] ", currentRule, " => ", currentRule.Action())
	} else {
		r.logger.DebugContext(ctx, "match[", ruleIndex, "] => ", currentRule.Action())
	}
}

type exchangeWithRulesResult struct {
	response     *mDNS.Msg
	transport    adapter.DNSTransport
	rejectAction *R.RuleActionReject
	err          error
}

const dnsRespondMissingResponseMessage = "respond action requires an evaluated response from a preceding evaluate action"

type dnsRuleWalkState struct {
	ruleIndex        int
	lastLoggedIndex  int
	effectiveOptions adapter.DNSQueryOptions
	anonymousFuture  *dnsEvaluatedFuture
	namedFutures     map[string]*dnsEvaluatedFuture
	namedResponses   map[string]*mDNS.Msg
	futures          []*dnsEvaluatedFuture
	armedRules       []*dnsArmedRule
	terminalFuture   *dnsEvaluatedFuture
	terminalIndex    int
	wake             chan struct{}
	policy           bool
	completion       atomic.Uint64
	publication      sync.Mutex
	deferred         *dnsEvaluatedFuture
}

func (s *dnsRuleWalkState) anonymousResponse() *mDNS.Msg {
	if s.anonymousFuture == nil {
		return nil
	}
	return s.anonymousFuture.view()
}

type dnsEvaluatedFuture struct {
	tag          string
	terminal     bool
	transport    adapter.DNSTransport
	cancel       context.CancelFunc
	done         chan struct{}
	response     *mDNS.Msg
	err          error
	settled      bool
	sequence     uint64
	completedAt  time.Time
	encryptedDNS encryptedDNSPolicyCandidate
	proxy        *encryptedDNSProxyObservation
}

func (f *dnsEvaluatedFuture) resolved() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

func (f *dnsEvaluatedFuture) view() *mDNS.Msg {
	if !f.resolved() || f.err != nil {
		return nil
	}
	return f.response
}

func (f *dnsEvaluatedFuture) selectedResult(response *mDNS.Msg) exchangeWithRulesResult {
	f.proxy.recordSelectedResult(response)
	return exchangeWithRulesResult{response: response, transport: f.transport, err: f.err}
}

type dnsArmedRule struct {
	ruleIndex       int
	rule            adapter.DNSRule
	futures         []*dnsEvaluatedFuture
	anonymousFuture *dnsEvaluatedFuture
	bindsAnonymous  bool
	options         adapter.DNSQueryOptions
}

type dnsPendingExchange struct {
	clientQuery bool
	fallback    string
	transport   adapter.DNSTransport
	options     adapter.DNSQueryOptions
	future      *dnsEvaluatedFuture
}

type dnsWalkSuspension struct {
	await   *dnsEvaluatedFuture
	drain   bool
	pending *dnsPendingExchange
}

func (r *Router) launchDNSEvaluate(ctx context.Context, state *dnsRuleWalkState, tag string, transport adapter.DNSTransport, message *mDNS.Msg, options adapter.DNSQueryOptions, clientQuery bool) *dnsEvaluatedFuture {
	if state.wake == nil {
		state.wake = make(chan struct{}, 1)
	}
	wake := state.wake
	exchangeCtx, cancel := context.WithCancel(adapter.OverrideContext(ctx))
	future := &dnsEvaluatedFuture{
		tag:       tag,
		transport: transport,
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	state.futures = append(state.futures, future)
	if state.policy && (ctx.Err() != nil || dnsPolicyDeadlineExpired(ctx)) {
		future.err = context.DeadlineExceeded
		if ctx.Err() != nil {
			future.err = ctx.Err()
		}
		close(future.done)
		return future
	}
	if state.policy {
		if query := encryptedDNSQueryFrom(ctx); query != nil {
			future.encryptedDNS.query = query
			exchangeCtx = context.WithValue(exchangeCtx, encryptedDNSPolicyCandidateKey{}, &future.encryptedDNS)
		}
	}
	if clientQuery {
		exchangeCtx = observeClientDNSResolver(exchangeCtx, transport)
		future.proxy = encryptedDNSProxyFrom(exchangeCtx, encryptedDNSQueryFrom(exchangeCtx))
	}
	r.client.ExchangeAsync(exchangeCtx, transport, message, r.finalizeExchangeOptions(options), nil, func(response *mDNS.Msg, err error) {
		if state.policy {
			state.publication.Lock()
		}
		future.response = response
		future.err = err
		future.completedAt = time.Now()
		future.sequence = state.completion.Add(1)
		close(future.done)
		if state.policy {
			state.publication.Unlock()
		}
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	return future
}

func (r *Router) settleDNSFutures(ctx context.Context, message *mDNS.Msg, state *dnsRuleWalkState) {
	for _, future := range state.futures {
		if future.settled || !future.resolved() {
			continue
		}
		future.settled = true
		if future.err != nil && !future.terminal {
			r.logger.ErrorContext(ctx, E.Cause(future.err, "exchange failed for ", FormatQuestion(message.Question[0].String())))
		}
		if future.tag == "" {
			continue
		}
		newResponses := make(map[string]*mDNS.Msg, len(state.namedResponses)+1)
		maps.Copy(newResponses, state.namedResponses)
		newResponses[future.tag] = future.view()
		state.namedResponses = newResponses
	}
}

func cancelDNSFutures(state *dnsRuleWalkState) {
	for _, future := range state.futures {
		future.cancel()
	}
}

func dnsRefusedResponse(message *mDNS.Msg) *mDNS.Msg {
	return &mDNS.Msg{
		Id:       message.Id,
		Rcode:    mDNS.RcodeRefused,
		Response: true,
		Question: []mDNS.Question{message.Question[0]},
	}
}

func (r *Router) finalizeExchangeOptions(options adapter.DNSQueryOptions) adapter.DNSQueryOptions {
	if options.Strategy == C.DomainStrategyAsIS {
		options.Strategy = r.defaultDomainStrategy
	}
	return options
}

func (r *Router) queryTimeout(timeout time.Duration) time.Duration {
	if timeout != 0 {
		return timeout
	}
	if client, ok := r.client.(*Client); ok {
		return client.timeout
	}
	return C.DNSTimeout
}

func (r *Router) walkDNSRules(ctx context.Context, rules []adapter.DNSRule, message *mDNS.Msg, state *dnsRuleWalkState, allowFakeIP bool) (exchangeWithRulesResult, *dnsWalkSuspension) {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		panic("no context")
	}
	for ; state.ruleIndex < len(rules); state.ruleIndex++ {
		if state.policy && (ctx.Err() != nil || dnsPolicyDeadlineExpired(ctx)) {
			return r.finishDNSPolicyDeadline(ctx, rules, message, state), nil
		}
		currentRule := rules[state.ruleIndex]
		hasBindings := len(currentRule.MatchResponseTags()) > 0 || currentRule.MatchResponseAnonymous()
		if hasBindings {
			r.settleDNSFutures(ctx, message, state)
			if currentRule.Race() {
				var (
					pendingFutures  []*dnsEvaluatedFuture
					anonymousFuture *dnsEvaluatedFuture
				)
				for _, responseTag := range currentRule.MatchResponseTags() {
					future := state.namedFutures[responseTag]
					if future != nil && !future.resolved() {
						pendingFutures = append(pendingFutures, future)
					}
				}
				bindsAnonymous := currentRule.MatchResponseAnonymous()
				if bindsAnonymous {
					anonymousFuture = state.anonymousFuture
					if anonymousFuture != nil && !anonymousFuture.resolved() {
						pendingFutures = append(pendingFutures, anonymousFuture)
					}
				}
				if len(pendingFutures) > 0 {
					r.logger.DebugContext(ctx, "armed[", state.ruleIndex, "] ", currentRule, " => ", currentRule.Action())
				}
				state.armedRules = append(state.armedRules, &dnsArmedRule{
					ruleIndex:       state.ruleIndex,
					rule:            currentRule,
					futures:         pendingFutures,
					anonymousFuture: anonymousFuture,
					bindsAnonymous:  bindsAnonymous,
					options:         state.effectiveOptions,
				})
				if len(pendingFutures) == 0 {
					sweepResult, sweepPending, committed := r.sweepArmedDNSRules(ctx, message, state, allowFakeIP)
					if committed {
						if sweepPending != nil {
							state.armedRules = nil
							return exchangeWithRulesResult{}, &dnsWalkSuspension{pending: sweepPending}
						}
						return sweepResult, nil
					}
				}
				continue
			}
			var awaitFuture *dnsEvaluatedFuture
			for _, responseTag := range currentRule.MatchResponseTags() {
				future := state.namedFutures[responseTag]
				if future != nil && !future.resolved() {
					awaitFuture = future
					break
				}
			}
			if awaitFuture == nil && currentRule.MatchResponseAnonymous() {
				if future := state.anonymousFuture; future != nil && !future.resolved() {
					awaitFuture = future
				}
			}
			if awaitFuture != nil {
				return exchangeWithRulesResult{}, &dnsWalkSuspension{await: awaitFuture}
			}
			// A callback may publish after the first settlement scan but
			// before readiness is checked. All bound futures are now done;
			// install their responses before matching this non-racing rule.
			r.settleDNSFutures(ctx, message, state)
		}
		metadata.ResetRuleCache()
		metadata.DNSResponse = state.anonymousResponse()
		metadata.NamedDNSResponses = state.namedResponses
		metadata.DestinationAddressMatchFromResponse = false
		if !currentRule.Match(metadata) {
			continue
		}
		if state.lastLoggedIndex != state.ruleIndex {
			state.lastLoggedIndex = state.ruleIndex
			r.logRuleMatch(ctx, state.ruleIndex, currentRule)
		}
		if state.policy && (ctx.Err() != nil || dnsPolicyDeadlineExpired(ctx)) {
			// Matching and logging can outlive the top-of-iteration check.
			// Reuse deadline arbitration: retain pre-cutoff publications but
			// never admit a late response or begin another action after cutoff.
			return r.finishDNSPolicyDeadline(ctx, rules, message, state), nil
		}
		switch action := currentRule.Action().(type) {
		case *R.RuleActionDNSRouteOptions:
			r.applyDNSRouteOptions(&state.effectiveOptions, *action)
		case *R.RuleActionEvaluate:
			transport, loaded := r.transports(ctx).Transport(action.Server)
			if !loaded {
				r.logger.ErrorContext(ctx, "transport not found: ", action.Server)
				if action.Tag == "" {
					state.anonymousFuture = nil
				}
				continue
			}
			if !action.Speculative && len(state.armedRules) > 0 {
				return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
			}
			queryOptions := state.effectiveOptions
			r.applyDNSRouteOptions(&queryOptions, action.RuleActionDNSRouteOptions)
			future := r.launchDNSEvaluate(ctx, state, action.Tag, transport, message, queryOptions, allowFakeIP)
			if action.Tag == "" {
				state.anonymousFuture = future
			} else {
				if state.namedFutures == nil {
					state.namedFutures = make(map[string]*dnsEvaluatedFuture)
				}
				state.namedFutures[action.Tag] = future
			}
		case *R.RuleActionRespond:
			if action.Mode == "fallback" {
				if len(state.armedRules) > 0 {
					return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
				}
				return dnsPolicyFallback(message, state), nil
			}
			if len(state.armedRules) > 0 {
				return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
			}
			if responseTag := currentRule.MatchResponseTag(); responseTag != "" {
				namedResponse := state.namedResponses[responseTag]
				if namedResponse == nil {
					return exchangeWithRulesResult{
						err: E.New(dnsRespondMissingResponseMessage),
					}, nil
				}
				return state.namedFutures[responseTag].selectedResult(namedResponse), nil
			}
			if !hasBindings {
				if future := state.anonymousFuture; future != nil && !future.resolved() {
					return exchangeWithRulesResult{}, &dnsWalkSuspension{await: future}
				}
			}
			response := state.anonymousResponse()
			if response == nil {
				return exchangeWithRulesResult{
					err: E.New(dnsRespondMissingResponseMessage),
				}, nil
			}
			return state.anonymousFuture.selectedResult(response), nil
		case *R.RuleActionDNSRoute:
			queryOptions := state.effectiveOptions
			transport, status := r.resolveDNSRoute(ctx, action.Server, action.RuleActionDNSRouteOptions, allowFakeIP, &queryOptions)
			switch status {
			case dnsRouteStatusMissing:
				r.logger.ErrorContext(ctx, "transport not found: ", action.Server)
				continue
			case dnsRouteStatusSkipped:
				continue
			}
			if len(state.armedRules) > 0 {
				if action.Speculative && state.terminalFuture == nil {
					future := r.launchDNSEvaluate(ctx, state, "", transport, message, queryOptions, allowFakeIP)
					future.terminal = true
					state.terminalFuture = future
					state.terminalIndex = state.ruleIndex
				}
				return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
			}
			if state.terminalFuture != nil && state.terminalIndex == state.ruleIndex {
				return exchangeWithRulesResult{}, &dnsWalkSuspension{pending: &dnsPendingExchange{transport: state.terminalFuture.transport, future: state.terminalFuture}}
			}
			return exchangeWithRulesResult{}, &dnsWalkSuspension{pending: &dnsPendingExchange{
				transport: transport, options: queryOptions, fallback: clientFallback(action, allowFakeIP), clientQuery: allowFakeIP,
			}}
		case *R.RuleActionReject:
			if len(state.armedRules) > 0 {
				return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
			}
			switch action.Method {
			case C.RuleActionRejectMethodDefault:
				return exchangeWithRulesResult{
					response:     dnsRefusedResponse(message),
					rejectAction: action,
				}, nil
			case C.RuleActionRejectMethodDrop:
				return exchangeWithRulesResult{
					rejectAction: action,
					err:          R.ErrDrop,
				}, nil
			}
		case *R.RuleActionPredefined:
			if len(state.armedRules) > 0 {
				return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
			}
			return exchangeWithRulesResult{
				response: r.predefinedDNSResponse(ctx, action, message, metadata),
			}, nil
		}
	}
	if len(state.armedRules) > 0 {
		return exchangeWithRulesResult{}, &dnsWalkSuspension{drain: true}
	}
	return exchangeWithRulesResult{}, &dnsWalkSuspension{pending: &dnsPendingExchange{
		transport: r.transports(ctx).Default(), options: state.effectiveOptions, clientQuery: allowFakeIP,
	}}
}

func (r *Router) exchangeWithRules(ctx context.Context, rules []adapter.DNSRule, message *mDNS.Msg, options adapter.DNSQueryOptions, allowFakeIP bool) exchangeWithRulesResult {
	state := dnsRuleWalkState{effectiveOptions: options, lastLoggedIndex: -1, policy: options.Policy != ""}
	result, suspension := r.walkDNSRules(ctx, rules, message, &state, allowFakeIP)
	if suspension == nil {
		cancelDNSFutures(&state)
		return result
	}
	return r.resumeExchangeWithRules(ctx, rules, message, &state, allowFakeIP, suspension)
}

func (r *Router) resumeExchangeWithRules(ctx context.Context, rules []adapter.DNSRule, message *mDNS.Msg, state *dnsRuleWalkState, allowFakeIP bool, suspension *dnsWalkSuspension) exchangeWithRulesResult {
	defer cancelDNSFutures(state)
	for {
		r.settleDNSFutures(ctx, message, state)
		sweepResult, sweepPending, committed := r.sweepArmedDNSRules(ctx, message, state, allowFakeIP)
		if committed {
			if sweepPending != nil {
				return r.finishPendingExchange(ctx, message, state, sweepPending)
			}
			return sweepResult
		}
		if suspension != nil {
			if suspension.pending != nil {
				return r.finishPendingExchange(ctx, message, state, suspension.pending)
			}
			if (suspension.await != nil && !suspension.await.resolved()) || (suspension.drain && len(state.armedRules) > 0) {
				select {
				case <-state.wake:
				case <-ctx.Done():
					if state.policy {
						return r.finishDNSPolicyDeadline(ctx, rules, message, state)
					}
					return exchangeWithRulesResult{err: ctx.Err()}
				}
				continue
			}
		}
		var result exchangeWithRulesResult
		result, suspension = r.walkDNSRules(ctx, rules, message, state, allowFakeIP)
		if suspension == nil {
			return result
		}
	}
}

func (r *Router) sweepArmedDNSRules(ctx context.Context, message *mDNS.Msg, state *dnsRuleWalkState, allowFakeIP bool) (exchangeWithRulesResult, *dnsPendingExchange, bool) {
	metadata := adapter.ContextFrom(ctx)
	var policyReady map[*dnsArmedRule]uint64
	if state.policy {
		// A single publication boundary covers metadata settlement and the
		// ready snapshot. No earlier published completion can be skipped just
		// because the preceding unlocked settlement scan visited it too early.
		state.publication.Lock()
		r.settleDNSFutures(ctx, message, state)
		order := make(map[*dnsArmedRule]uint64, len(state.armedRules))
		policyReady = order
		for _, armed := range state.armedRules {
			future := policyArmedFuture(state, armed)
			order[armed] = ^uint64(0)
			if future == nil {
				order[armed] = 0
			} // A-only candidates have no AAAA future.
			if future != nil && future.settled && policyFutureInBudget(ctx, future) {
				order[armed] = future.sequence
			}
		}
		sort.SliceStable(state.armedRules, func(i, j int) bool { return order[state.armedRules[i]] < order[state.armedRules[j]] })
		state.publication.Unlock()
	}
	for index := 0; index < len(state.armedRules); {
		armed := state.armedRules[index]
		if state.policy && policyReady[armed] == ^uint64(0) {
			index++
			continue
		}
		if state.policy {
			future := policyArmedFuture(state, armed)
			if future != nil && future.resolved() && !policyFutureInBudget(ctx, future) {
				state.armedRules = append(state.armedRules[:index], state.armedRules[index+1:]...)
				continue
			}
		}
		ready := true
		for _, future := range armed.futures {
			if !future.resolved() {
				ready = false
				break
			}
		}
		if !ready {
			index++
			continue
		}
		if !state.policy {
			// Ordinary racing rules have no policy publication snapshot.
			// A newly ready binding must also be present in match metadata.
			r.settleDNSFutures(ctx, message, state)
		}
		state.armedRules = append(state.armedRules[:index], state.armedRules[index+1:]...)
		metadata.ResetRuleCache()
		if armed.bindsAnonymous {
			if armed.anonymousFuture != nil {
				metadata.DNSResponse = armed.anonymousFuture.view()
			} else {
				metadata.DNSResponse = nil
			}
		} else {
			metadata.DNSResponse = state.anonymousResponse()
		}
		metadata.NamedDNSResponses = state.namedResponses
		metadata.DestinationAddressMatchFromResponse = false
		if !armed.rule.Match(metadata) {
			continue
		}
		r.logRuleMatch(ctx, armed.ruleIndex, armed.rule)
		switch action := armed.rule.Action().(type) {
		case *R.RuleActionRespond:
			if action.Mode == "defer" {
				future := policyArmedFuture(state, armed)
				if future != nil && future.view() != nil && (state.deferred == nil || future.sequence < state.deferred.sequence) {
					state.deferred = future
				}
				continue
			}
			var (
				response *mDNS.Msg
				future   *dnsEvaluatedFuture
			)
			if responseTag := armed.rule.MatchResponseTag(); responseTag != "" {
				response = state.namedResponses[responseTag]
				future = state.namedFutures[responseTag]
			} else if armed.anonymousFuture != nil {
				response = armed.anonymousFuture.view()
				future = armed.anonymousFuture
			} else if state.anonymousFuture != nil {
				response = state.anonymousResponse()
				future = state.anonymousFuture
			}
			if response == nil {
				return exchangeWithRulesResult{
					err: E.New(dnsRespondMissingResponseMessage),
				}, nil, true
			}
			return future.selectedResult(response), nil, true
		case *R.RuleActionDNSRoute:
			queryOptions := armed.options
			transport, status := r.resolveDNSRoute(ctx, action.Server, action.RuleActionDNSRouteOptions, allowFakeIP, &queryOptions)
			switch status {
			case dnsRouteStatusMissing:
				r.logger.ErrorContext(ctx, "transport not found: ", action.Server)
				continue
			case dnsRouteStatusSkipped:
				continue
			}
			return exchangeWithRulesResult{}, &dnsPendingExchange{
				transport: transport, options: queryOptions, fallback: clientFallback(action, allowFakeIP), clientQuery: allowFakeIP,
			}, true
		case *R.RuleActionReject:
			switch action.Method {
			case C.RuleActionRejectMethodDefault:
				return exchangeWithRulesResult{
					response:     dnsRefusedResponse(message),
					rejectAction: action,
				}, nil, true
			case C.RuleActionRejectMethodDrop:
				return exchangeWithRulesResult{
					rejectAction: action,
					err:          R.ErrDrop,
				}, nil, true
			}
		case *R.RuleActionPredefined:
			return exchangeWithRulesResult{
				response: r.predefinedDNSResponse(ctx, action, message, nil),
			}, nil, true
		}
	}
	return exchangeWithRulesResult{}, nil, false
}

func (r *Router) finishPendingExchange(ctx context.Context, message *mDNS.Msg, state *dnsRuleWalkState, pending *dnsPendingExchange) exchangeWithRulesResult {
	for _, future := range state.futures {
		if future != pending.future {
			future.cancel()
		}
	}
	if pending.future != nil {
		defer recordEncryptedDNSPolicyTimeout(ctx, pending.future)
		select {
		case <-pending.future.done:
		case <-ctx.Done():
			return exchangeWithRulesResult{err: ctx.Err()}
		}
		return pending.future.selectedResult(pending.future.view())
	}
	ctx = pending.observeResolver(ctx)
	response, err := r.client.Exchange(adapter.OverrideContext(ctx), pending.transport, message, r.finalizeExchangeOptions(pending.options), nil)
	if backup, options := r.addressFallback(ctx, message, pending, response, err); backup != nil {
		response, err = r.client.Exchange(adapter.OverrideContext(ctx), backup, message, options, nil)
		if err == nil && backup.Type() == C.DNSTypeFakeIP {
			recordTemporaryFakeIP(ctx, pending.transport.Tag(), response)
		}
		return exchangeWithRulesResult{response: response, transport: backup, err: err}
	}
	if completionErr := dnsPolicyCompletionError(ctx, time.Now()); completionErr != nil {
		return exchangeWithRulesResult{transport: pending.transport, err: completionErr}
	}
	return exchangeWithRulesResult{
		response:  response,
		transport: pending.transport,
		err:       err,
	}
}

func (r *Router) exchangeWithRulesAsync(ctx context.Context, rules []adapter.DNSRule, message *mDNS.Msg, options adapter.DNSQueryOptions, allowFakeIP bool, callback func(result exchangeWithRulesResult)) {
	state := &dnsRuleWalkState{effectiveOptions: options, lastLoggedIndex: -1}
	result, suspension := r.walkDNSRules(ctx, rules, message, state, allowFakeIP)
	if suspension == nil {
		cancelDNSFutures(state)
		callback(result)
		return
	}
	if suspension.pending != nil && suspension.pending.future == nil {
		cancelDNSFutures(state)
		pending := suspension.pending
		ctx = pending.observeResolver(ctx)
		r.client.ExchangeAsync(adapter.OverrideContext(ctx), pending.transport, message, r.finalizeExchangeOptions(pending.options), nil, func(response *mDNS.Msg, err error) {
			if backup, options := r.addressFallback(ctx, message, pending, response, err); backup != nil {
				r.client.ExchangeAsync(adapter.OverrideContext(ctx), backup, message, options, nil, func(response *mDNS.Msg, err error) {
					if err == nil && backup.Type() == C.DNSTypeFakeIP {
						recordTemporaryFakeIP(ctx, pending.transport.Tag(), response)
					}
					callback(exchangeWithRulesResult{response: response, transport: backup, err: err})
				})
				return
			}
			callback(exchangeWithRulesResult{
				response:  response,
				transport: pending.transport,
				err:       err,
			})
		})
		return
	}
	go func() {
		callback(r.resumeExchangeWithRules(ctx, rules, message, state, allowFakeIP, suspension))
	}()
}

func (r *Router) resolveLookupStrategy(options adapter.DNSQueryOptions) C.DomainStrategy {
	if options.LookupStrategy != C.DomainStrategyAsIS {
		return options.LookupStrategy
	}
	if options.Strategy != C.DomainStrategyAsIS {
		return options.Strategy
	}
	return r.defaultDomainStrategy
}

func withLookupQueryMetadata(ctx context.Context, qType uint16) context.Context {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.QueryType = qType
	metadata.NetworkCanary = false
	metadata.NetworkCanaryDNSUnconfirmed = false
	metadata.NetworkCanarySSIDConfirmed = false
	metadata.QueryClientSubnet = netip.Prefix{}
	metadata.QueryDNSSEC = false
	metadata.IPVersion = 0
	switch qType {
	case mDNS.TypeA:
		metadata.IPVersion = 4
	case mDNS.TypeAAAA:
		metadata.IPVersion = 6
	}
	return ctx
}

func filterAddressesByQueryType(addresses []netip.Addr, qType uint16) []netip.Addr {
	switch qType {
	case mDNS.TypeA:
		return common.Filter(addresses, func(address netip.Addr) bool {
			return address.Is4()
		})
	case mDNS.TypeAAAA:
		return common.Filter(addresses, func(address netip.Addr) bool {
			return address.Is6()
		})
	default:
		return addresses
	}
}

func (r *Router) lookupWithRules(ctx context.Context, rules []adapter.DNSRule, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	strategy := r.resolveLookupStrategy(options)
	lookupOptions := options
	if strategy != C.DomainStrategyAsIS {
		lookupOptions.Strategy = strategy
	}
	if strategy == C.DomainStrategyIPv4Only {
		return r.lookupWithRulesType(ctx, rules, domain, mDNS.TypeA, lookupOptions)
	}
	if strategy == C.DomainStrategyIPv6Only {
		return r.lookupWithRulesType(ctx, rules, domain, mDNS.TypeAAAA, lookupOptions)
	}
	response4, response6, err := runRuntimeLookupPair(ctx, r.runtimeResource, func(workerCtx context.Context, qType uint16) ([]netip.Addr, error) {
		return r.lookupWithRulesType(workerCtx, rules, domain, qType, lookupOptions)
	})
	if len(response4) == 0 && len(response6) == 0 {
		return nil, err
	}
	return sortAddresses(response4, response6, strategy), nil
}

func (r *Router) lookupWithRulesType(ctx context.Context, rules []adapter.DNSRule, domain string, qType uint16, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	request := &mDNS.Msg{
		RecursionDesired: true,
		Question: []mDNS.Question{{
			Name:   mDNS.Fqdn(domain),
			Qtype:  qType,
			Qclass: mDNS.ClassINET,
		}},
	}
	exchangeResult := r.exchangeWithRules(withLookupQueryMetadata(ctx, qType), rules, request, options, false)
	if exchangeResult.rejectAction != nil {
		return nil, exchangeResult.rejectAction.Error(ctx)
	}
	if exchangeResult.err != nil {
		return nil, exchangeResult.err
	}
	if exchangeResult.response.Rcode != mDNS.RcodeSuccess {
		return nil, RcodeError(exchangeResult.response.Rcode)
	}
	return filterAddressesByQueryType(MessageToAddresses(exchangeResult.response), qType), nil
}

type dnsExchangeContext struct {
	ctx           context.Context
	rules         []adapter.DNSRule
	legacyDNSMode bool
	metadata      *adapter.InboundContext
}

func (r *Router) prepareExchange(ctx context.Context, message *mDNS.Msg, options *adapter.DNSQueryOptions, ruleSetRouter adapter.Router) (*dnsExchangeContext, *mDNS.Msg, error) {
	if r.powerManager != nil {
		recorder := r.powerManager.Recorder()
		if recorder != nil {
			var domain string
			if len(message.Question) == 1 {
				domain = message.Question[0].Name
			}
			recorder.CountDNSQuery(domain)
		}
	}
	if len(message.Question) != 1 {
		r.logger.WarnContext(ctx, "bad question size: ", len(message.Question))
		return nil, &mDNS.Msg{
			Id:       message.Id,
			Response: true,
			Rcode:    mDNS.RcodeFormatError,
			Question: message.Question,
		}, nil
	}
	if isResolverDiscoveryQuery(message.Question[0]) {
		r.logger.DebugContext(ctx, "rejected resolver discovery query ", FormatQuestion(message.Question[0].String()))
		return nil, &mDNS.Msg{
			Id:                 message.Id,
			Response:           true,
			RecursionDesired:   message.RecursionDesired,
			RecursionAvailable: true,
			Rcode:              mDNS.RcodeSuccess,
			Question:           message.Question,
		}, nil
	}
	r.rulesAccess.RLock()
	if r.closing {
		r.rulesAccess.RUnlock()
		return nil, nil, E.New("dns router closed")
	}
	rules := r.ordinaryDNSRules()
	legacyDNSMode := r.legacyDNSMode
	r.rulesAccess.RUnlock()
	r.logger.DebugContext(ctx, "exchange ", FormatQuestion(message.Question[0].String()))
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.DNSResolverPolicy = ""
	metadata.RuleSetRouter = ruleSetRouter
	metadata.Destination = M.Socksaddr{}
	metadata.QueryType = message.Question[0].Qtype
	metadata.NetworkCanary = metadata.NetworkCanary && metadata.QueryType == mDNS.TypeA && message.Question[0].Qclass == mDNS.ClassINET
	metadata.NetworkCanaryDNSUnconfirmed = false
	metadata.NetworkCanarySSIDConfirmed = false
	metadata.DNSResponse = nil
	metadata.NamedDNSResponses = nil
	metadata.DestinationAddressMatchFromResponse = false
	switch metadata.QueryType {
	case mDNS.TypeA:
		metadata.IPVersion = 4
	case mDNS.TypeAAAA:
		metadata.IPVersion = 6
	}
	metadata.Domain = FqdnToDomain(message.Question[0].Name)
	if r.proxyIPv4Only && metadata.InboundType == C.TypeTun && options.Transport == nil && options.Strategy == C.DomainStrategyAsIS {
		switch metadata.QueryType {
		case mDNS.TypeAAAA, mDNS.TypeHTTPS, mDNS.TypeSVCB:
			// The runtime lease pins the same routing rules and selected
			// outbounds as this DNS query, including after a hot commit.
			router := r.ruleSetRouter(ctx)
			if router == nil {
				router = service.FromContext[adapter.Router](r.ctx)
			}
			if classifier, ok := router.(interface{ ProxyDNSDestination(string, string) bool }); ok &&
				classifier.ProxyDNSDestination(metadata.Inbound, metadata.Domain) {
				options.Strategy = C.DomainStrategyIPv4Only
			}
		}
	}
	metadata.QueryClientSubnet = clientSubnetFromMessage(message)
	edns0Option := message.IsEdns0()
	metadata.QueryDNSSEC = edns0Option != nil && edns0Option.Do()
	return &dnsExchangeContext{
		ctx:           ctx,
		rules:         rules,
		legacyDNSMode: legacyDNSMode,
		metadata:      metadata,
	}, nil, nil
}

func (r *Router) recordReverseMapping(message *mDNS.Msg, response *mDNS.Msg, transport adapter.DNSTransport) {
	if r.dnsECHPublicNames == nil || len(message.Question) == 0 || response == nil || response.Rcode != mDNS.RcodeSuccess {
		return
	}
	if transport != nil && transport.Type() == C.DNSTypeFakeIP {
		return
	}
	question := message.Question[0]
	domain := FqdnToDomain(question.Name)
	if port, origin, found := strings.Cut(domain, "._https."); found && question.Qtype == mDNS.TypeHTTPS && strings.HasPrefix(port, "_") {
		domain = origin
	}
	var (
		addresses       []netip.Addr
		foundPublicName bool
	)
	for _, answer := range response.Answer {
		lifetime := time.Duration(max(answer.Header().Ttl, 1)) * time.Second
		if record, isHTTPS := answer.(*mDNS.HTTPS); isHTTPS {
			publicName := echPublicName(record)
			if publicName != "" {
				foundPublicName = true
				publicNameLifetime := max(lifetime, C.DefaultDNSTTL*time.Second)
				mappedName, expireAt, loaded := r.dnsECHPublicNames.GetWithLifetime(domain)
				if !loaded || mappedName != publicName || time.Until(expireAt) < publicNameLifetime {
					r.dnsECHPublicNames.AddWithLifetime(domain, publicName, publicNameLifetime)
				}
			}
		}
		if r.dnsReverseMapping == nil {
			continue
		}
		addresses = adapter.AppendDNSRecordAddresses(addresses[:0], answer)
		for _, address := range addresses {
			mappedDomain, expireAt, loaded := r.dnsReverseMapping.GetWithLifetime(address)
			if loaded && mappedDomain == domain && time.Until(expireAt) >= lifetime {
				continue
			}
			r.dnsReverseMapping.AddWithLifetime(address, domain, lifetime)
		}
	}
	if question.Qtype == mDNS.TypeHTTPS && !foundPublicName {
		r.dnsECHPublicNames.Remove(domain)
	}
}

func echPublicName(record *mDNS.HTTPS) string {
	const extensionEncryptedClientHello = 0xfe0d
	for _, value := range record.Value {
		echConfig, isECHConfig := value.(*mDNS.SVCBECHConfig)
		if !isECHConfig {
			continue
		}
		configList := cryptobyte.String(echConfig.ECH)
		var configs cryptobyte.String
		if !configList.ReadUint16LengthPrefixed(&configs) {
			return ""
		}
		for !configs.Empty() {
			var (
				version           uint16
				contents          cryptobyte.String
				configID          uint8
				kemID             uint16
				publicKey         cryptobyte.String
				cipherSuites      cryptobyte.String
				maximumNameLength uint8
				publicName        cryptobyte.String
			)
			if !configs.ReadUint16(&version) || !configs.ReadUint16LengthPrefixed(&contents) {
				return ""
			}
			if version == extensionEncryptedClientHello &&
				contents.ReadUint8(&configID) &&
				contents.ReadUint16(&kemID) &&
				contents.ReadUint16LengthPrefixed(&publicKey) &&
				contents.ReadUint16LengthPrefixed(&cipherSuites) &&
				contents.ReadUint8(&maximumNameLength) &&
				contents.ReadUint8LengthPrefixed(&publicName) {
				return string(publicName)
			}
		}
	}
	return ""
}

func (r *Router) lookupPredefinedNeighbor(ctx context.Context, server string, domain string) []netip.Addr {
	if server == "" {
		return nil
	}
	transport, _ := r.transports(ctx).Transport(server)
	neighbor, ok := transport.(adapter.DNSTransportWithNeighborLookup)
	if !ok {
		return nil
	}
	return neighbor.LookupNeighbor(ctx, domain)
}

func (r *Router) predefinedDNSResponse(ctx context.Context, action *R.RuleActionPredefined, message *mDNS.Msg, metadata *adapter.InboundContext) *mDNS.Msg {
	question := message.Question[0]
	if question.Qclass == mDNS.ClassINET && (question.Qtype == mDNS.TypeA || question.Qtype == mDNS.TypeAAAA) {
		addresses := r.lookupPredefinedNeighbor(ctx, action.NeighborServer, question.Name)
		if len(addresses) > 0 {
			// Each query observes the current local snapshot. A different
			// address family must not replace the original fallback.
			response := FixedResponse(message.Id, question, addresses, 0)
			if len(response.Answer) > 0 {
				return response
			}
		}
	}
	response := action.Response(message)
	if metadata == nil {
		return response
	}
	if action.NetworkCanaryFallback && metadata.NetworkCanaryDNSUnconfirmed {
		response.Rcode = mDNS.RcodeServerFailure
	}
	if action.NetworkCanarySSIDFallback && metadata.NetworkCanary && metadata.NetworkCanarySSIDConfirmed {
		response.Rcode = mDNS.RcodeNameError
	}
	return response
}

func (r *Router) exchangeLegacy(ctx context.Context, exchangeCtx *dnsExchangeContext, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, adapter.DNSTransport, error) {
	var (
		transport adapter.DNSTransport
		rule      adapter.DNSRule
		ruleIndex int
	)
	ruleIndex = -1
	for {
		dnsCtx := adapter.OverrideContext(ctx)
		dnsOptions := options
		transport, rule, ruleIndex = r.matchDNS(ctx, exchangeCtx.rules, true, ruleIndex, isAddressQuery(message), &dnsOptions)
		if rule != nil {
			switch action := rule.Action().(type) {
			case *R.RuleActionReject:
				switch action.Method {
				case C.RuleActionRejectMethodDefault:
					return &mDNS.Msg{
						Id:       message.Id,
						Rcode:    mDNS.RcodeRefused,
						Response: true,
						Question: []mDNS.Question{message.Question[0]},
					}, nil, nil
				case C.RuleActionRejectMethodDrop:
					return nil, nil, R.ErrDrop
				}
			case *R.RuleActionPredefined:
				return r.predefinedDNSResponse(ctx, action, message, exchangeCtx.metadata), nil, nil
			}
		}
		responseCheck := addressLimitResponseCheck(rule, exchangeCtx.metadata)
		response, err := r.client.Exchange(dnsCtx, transport, message, r.finalizeExchangeOptions(dnsOptions), responseCheck)
		var rejected bool
		if err != nil {
			if errors.Is(err, ErrResponseRejectedCached) {
				rejected = true
				r.logger.DebugContext(ctx, E.Cause(err, "response rejected for ", FormatQuestion(message.Question[0].String())), " (cached)")
			} else if errors.Is(err, ErrResponseRejected) {
				rejected = true
				r.logger.DebugContext(ctx, E.Cause(err, "response rejected for ", FormatQuestion(message.Question[0].String())))
			} else if len(message.Question) > 0 {
				r.logger.ErrorContext(ctx, E.Cause(err, "exchange failed for ", FormatQuestion(message.Question[0].String())))
			} else {
				r.logger.ErrorContext(ctx, E.Cause(err, "exchange failed for <empty query>"))
			}
		}
		if responseCheck != nil && rejected {
			continue
		}
		return response, transport, err
	}
}

func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (answer *mDNS.Msg, resultErr error) {
	ctx = context.WithValue(ctx, fakeIPRouterAdmissionKey{}, true)
	ctx, releaseRuntime, ruleSetRouter, runtimeErr := r.acquireRuntimeOperation(ctx, &options)
	if runtimeErr != nil {
		return nil, runtimeErr
	}
	defer releaseRuntime()
	observedCtx := ctx
	ctx, query := r.observeForegroundEncryptedDNS(ctx)
	var rejected bool
	defer func() {
		query.publish(observedCtx, usableDNSResponse(answer, resultErr), rejected || R.IsRejected(resultErr))
	}()
	if options.Policy != "" {
		return r.exchangePolicy(ctx, message, options)
	}
	exchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message, &options, ruleSetRouter)
	if exchangeCtx == nil {
		return earlyResponse, err
	}
	ctx = exchangeCtx.ctx
	var (
		response  *mDNS.Msg
		transport adapter.DNSTransport
	)
	if options.Transport != nil {
		transport = options.Transport
		response, err = r.client.Exchange(ctx, transport, message, r.finalizeExchangeOptions(options), nil)
	} else if !exchangeCtx.legacyDNSMode {
		exchangeResult := r.exchangeWithRules(ctx, exchangeCtx.rules, message, options, true)
		rejected = exchangeResult.rejectAction != nil
		response, transport, err = exchangeResult.response, exchangeResult.transport, exchangeResult.err
		if err != nil && exchangeResult.rejectAction == nil {
			r.logger.ErrorContext(ctx, E.Cause(err, "exchange failed for ", FormatQuestion(message.Question[0].String())))
		}
	} else {
		response, transport, err = r.exchangeLegacy(ctx, exchangeCtx, message, options)
	}
	if err != nil {
		return nil, err
	}
	if transport != nil && transport.Type() == C.DNSTypeFakeIP {
		if err := protectFinalFakeIPAnswer(r.ctx, ctx, transport, response); err != nil {
			return nil, err
		}
	}
	if !options.DisableReverseMapping {
		r.recordReverseMapping(message, response, transport)
	}
	return response, nil
}

func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {
	ctx = context.WithValue(ctx, fakeIPRouterAdmissionKey{}, true)
	ctx, releaseCall, ruleSetRouter, runtimeErr := r.acquireRuntimeOperation(ctx, &options)
	if runtimeErr != nil {
		callback(nil, runtimeErr)
		return
	}
	defer releaseCall()
	ctx, releaseCallback, runtimeErr := adapter.AcquireRuntimeOperation(ctx, r.runtimeResource)
	if runtimeErr != nil {
		callback(nil, runtimeErr)
		return
	}
	originalCallback := callback
	observedCtx := ctx
	ctx, query := r.observeForegroundEncryptedDNS(ctx)
	var rejected bool
	callback = func(response *mDNS.Msg, err error) {
		defer releaseCallback()
		query.publish(observedCtx, usableDNSResponse(response, err), rejected || R.IsRejected(err))
		originalCallback(response, err)
	}

	if options.Policy != "" {
		go func() { callback(r.exchangePolicy(ctx, message, options)) }()
		return
	}
	exchangeCtx, earlyResponse, err := r.prepareExchange(ctx, message, &options, ruleSetRouter)
	if exchangeCtx == nil {
		callback(earlyResponse, err)
		return
	}
	ctx = exchangeCtx.ctx
	if options.Transport != nil {
		transport := options.Transport
		r.client.ExchangeAsync(ctx, transport, message, r.finalizeExchangeOptions(options), nil, func(response *mDNS.Msg, exchangeErr error) {
			r.finishExchangeAsync(ctx, message, options, transport, response, exchangeErr, callback)
		})
	} else if !exchangeCtx.legacyDNSMode {
		r.exchangeWithRulesAsync(ctx, exchangeCtx.rules, message, options, true, func(result exchangeWithRulesResult) {
			rejected = result.rejectAction != nil
			r.finishExchangeAsync(ctx, message, options, result.transport, result.response, result.err, callback)
		})
	} else {
		go func() {
			response, transport, exchangeErr := r.exchangeLegacy(ctx, exchangeCtx, message, options)
			r.finishExchangeAsync(ctx, message, options, transport, response, exchangeErr, callback)
		}()
	}
}

func (r *Router) finishExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, transport adapter.DNSTransport, response *mDNS.Msg, err error, callback func(response *mDNS.Msg, err error)) {
	if err != nil {
		callback(nil, err)
		return
	}
	if transport != nil && transport.Type() == C.DNSTypeFakeIP {
		if protectionErr := protectFinalFakeIPAnswer(r.ctx, ctx, transport, response); protectionErr != nil {
			callback(nil, protectionErr)
			return
		}
	}
	if !options.DisableReverseMapping {
		r.recordReverseMapping(message, response, transport)
	}
	callback(response, nil)
}

func (r *Router) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) (addresses []netip.Addr, resultErr error) {
	ctx, releaseRuntime, ruleSetRouter, runtimeErr := r.acquireRuntimeOperation(ctx, &options)
	if runtimeErr != nil {
		return nil, runtimeErr
	}
	defer releaseRuntime()
	observedCtx := ctx
	ctx, query := r.observeForegroundEncryptedDNS(ctx)
	defer func() {
		query.publish(observedCtx, usableDNSLookup(resultErr), R.IsRejected(resultErr))
	}()
	if options.Policy != "" {
		return r.lookupPolicy(ctx, domain, options)
	}
	if options.UseRules {
		if options.Transport != nil {
			return nil, E.New("rules lookup cannot specify a DNS transport")
		}
		// All A/AAAA queries, evaluate actions and fallback layers share this
		// deadline. Per-action timeouts may shorten it but cannot extend it.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.queryTimeout(options.Timeout))
		defer cancel()
	}
	r.rulesAccess.RLock()
	if r.closing {
		r.rulesAccess.RUnlock()
		return nil, E.New("dns router closed")
	}
	rules := r.ordinaryDNSRules()
	legacyDNSMode := r.legacyDNSMode
	r.rulesAccess.RUnlock()
	var (
		responseAddrs []netip.Addr
		err           error
	)
	printResult := func() {
		if err == nil && len(responseAddrs) == 0 {
			err = errDNSLookupEmpty
		}
		if err != nil {
			if errors.Is(err, ErrResponseRejectedCached) {
				r.logger.DebugContext(ctx, "response rejected for ", domain, " (cached)")
			} else if errors.Is(err, ErrResponseRejected) {
				r.logger.DebugContext(ctx, "response rejected for ", domain)
			} else if R.IsRejected(err) {
				r.logger.DebugContext(ctx, "lookup rejected for ", domain)
			} else if errors.Is(err, ErrNotCached) {
				r.logger.DebugContext(ctx, "cache-only lookup missed for ", domain)
			} else {
				r.logger.ErrorContext(ctx, E.Cause(err, "lookup failed for ", domain))
			}
		}
		if err != nil {
			err = E.Cause(err, "lookup ", domain)
		}
	}
	r.logger.DebugContext(ctx, "lookup domain ", domain)
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.DNSResolverPolicy = ""
	metadata.RuleSetRouter = ruleSetRouter
	metadata.Destination = M.Socksaddr{}
	metadata.Domain = FqdnToDomain(domain)
	metadata.DNSResponse = nil
	metadata.NamedDNSResponses = nil
	metadata.DestinationAddressMatchFromResponse = false
	if options.Transport != nil {
		transport := options.Transport
		if options.Strategy == C.DomainStrategyAsIS {
			options.Strategy = r.defaultDomainStrategy
		}
		responseAddrs, err = r.client.Lookup(ctx, transport, domain, options, nil)
	} else if !legacyDNSMode {
		responseAddrs, err = r.lookupWithRules(ctx, rules, domain, options)
	} else {
		var (
			transport adapter.DNSTransport
			rule      adapter.DNSRule
			ruleIndex int
		)
		ruleIndex = -1
		for {
			dnsCtx := adapter.OverrideContext(ctx)
			dnsOptions := options
			transport, rule, ruleIndex = r.matchDNS(ctx, rules, false, ruleIndex, true, &dnsOptions)
			if rule != nil {
				switch action := rule.Action().(type) {
				case *R.RuleActionReject:
					return nil, &R.RejectedError{Cause: action.Error(ctx)}
				case *R.RuleActionPredefined:
					responseAddrs = nil
					addresses := r.lookupPredefinedNeighbor(dnsCtx, action.NeighborServer, domain)
					if len(addresses) > 0 {
						strategy := r.resolveLookupStrategy(dnsOptions)
						switch strategy {
						case C.DomainStrategyIPv4Only:
							responseAddrs = filterAddressesByQueryType(addresses, mDNS.TypeA)
						case C.DomainStrategyIPv6Only:
							responseAddrs = filterAddressesByQueryType(addresses, mDNS.TypeAAAA)
						default:
							responseAddrs = sortAddresses(filterAddressesByQueryType(addresses, mDNS.TypeA), filterAddressesByQueryType(addresses, mDNS.TypeAAAA), strategy)
						}
						if len(responseAddrs) > 0 {
							err = nil
							goto response
						}
					}
					if action.Rcode != mDNS.RcodeSuccess {
						err = RcodeError(action.Rcode)
					} else {
						err = nil
						for _, answer := range action.Answer {
							switch record := answer.(type) {
							case *mDNS.A:
								responseAddrs = append(responseAddrs, M.AddrFromIP(record.A))
							case *mDNS.AAAA:
								responseAddrs = append(responseAddrs, M.AddrFromIP(record.AAAA))
							}
						}
					}
					goto response
				}
			}
			responseCheck := addressLimitResponseCheck(rule, metadata)
			if dnsOptions.Strategy == C.DomainStrategyAsIS {
				dnsOptions.Strategy = r.defaultDomainStrategy
			}
			responseAddrs, err = r.client.Lookup(dnsCtx, transport, domain, dnsOptions, responseCheck)
			if responseCheck == nil || err == nil {
				break
			}
			printResult()
		}
	}
response:
	printResult()
	if len(responseAddrs) > 0 {
		r.logger.InfoContext(ctx, "lookup succeed for ", domain, ": ", strings.Join(F.MapToString(responseAddrs), " "))
	}
	return responseAddrs, err
}

func isResolverDiscoveryQuery(question mDNS.Question) bool {
	return question.Qtype == mDNS.TypeSVCB && len(question.Name) > 5 && strings.EqualFold(question.Name[:5], "_dns.")
}

func isAddressQuery(message *mDNS.Msg) bool {
	for _, question := range message.Question {
		if question.Qtype == mDNS.TypeA || question.Qtype == mDNS.TypeAAAA || question.Qtype == mDNS.TypeHTTPS {
			return true
		}
	}
	return false
}

func addressLimitResponseCheck(rule adapter.DNSRule, metadata *adapter.InboundContext) func(response *mDNS.Msg) bool {
	if rule == nil || !rule.WithAddressLimit() {
		return nil
	}
	responseMetadata := *metadata
	return func(response *mDNS.Msg) bool {
		checkMetadata := responseMetadata
		return rule.MatchAddressLimit(&checkMetadata, response)
	}
}

func (r *Router) ClearCache() {
	r.client.ClearCache()
	if r.platformInterface != nil {
		r.platformInterface.ClearDNSCache()
	}
	if manager := service.FromContext[adapter.NetworkManager](r.ctx); manager != nil {
		manager.FlushSystemDNSCache()
	}
	if r.dnsReverseMapping != nil {
		r.dnsReverseMapping.Purge()
	}
	if r.dnsECHPublicNames != nil {
		r.dnsECHPublicNames.Purge()
	}
}

func (r *Router) LookupReverseMapping(ip netip.Addr) (string, bool) {
	if r.dnsReverseMapping == nil {
		return "", false
	}
	domain, loaded := r.dnsReverseMapping.Get(ip)
	return domain, loaded
}

func (r *Router) LookupECHPublicName(domain string) string {
	if r.dnsECHPublicNames == nil {
		return ""
	}
	publicName, _ := r.dnsECHPublicNames.Get(domain)
	return publicName
}

func (r *Router) ResetNetwork() {
	for _, transport := range r.transport.Transports() {
		transport.Reset()
	}
}

// transports is the admitted view's manager while this router serves that view.
// A retired router keeps its constructor manager rather than mixing graphs.
func (r *Router) transports(ctx context.Context) adapter.DNSTransportManager {
	if lease, loaded := adapter.RuntimeLeaseFromContext(ctx); loaded && lease.View().DNSRouter() == adapter.DNSRouter(r) {
		return lease.View().DNSTransportManager()
	}
	return r.transport
}

// ruleSetRouter is the admitted view's route leaf under the same condition, so
// late-bound rule sets (not dependencies of this router) match in that view.
// Otherwise rule items use their captured sets. For a retired router those
// late-bound sets may be closed and then intentionally match nothing.
func (r *Router) ruleSetRouter(ctx context.Context) adapter.Router {
	if lease, loaded := adapter.RuntimeLeaseFromContext(ctx); loaded && lease.View().DNSRouter() == adapter.DNSRouter(r) {
		return lease.View().Router()
	}
	return nil
}

// acquireRuntimeOperation first admits current for a caller without a graph,
// so late-bound transports resolve in the generation this router serves.
func (r *Router) acquireRuntimeOperation(ctx context.Context, options *adapter.DNSQueryOptions) (context.Context, func(), adapter.Router, error) {
	var admitted adapter.RuntimeView
	var preparation adapter.RuntimeDNSPreparation
	previous, loaded := adapter.RuntimeLeaseFromContext(ctx)
	// A staged query can share the published resolver before its own view exists.
	if !loaded {
		preparation = adapter.RuntimeDNSPreparationFromContext(ctx)
		if options.Timeout == 0 {
			options.Timeout = preparation.Timeout
		}
	}
	if loaded {
		if previous.View().DNSRouter() == adapter.DNSRouter(r) {
			// Transport and rule-set selection can reach beyond this router's
			// captured resources. Pin the admitted view for the whole query.
			full, err := adapter.ForkRuntimeView(previous)
			if err != nil {
				return nil, nil, nil, err
			}
			defer full.Release()
			admitted = full.View()
			ctx = adapter.ContextWithRuntimeLease(ctx, full)
		}
	} else if r.admission != nil {
		if current, err := r.admission.Acquire(); err == nil {
			// The operation forks its own continuation before this one is released.
			defer current.Release()
			if current.View().DNSRouter() == adapter.DNSRouter(r) {
				admitted = current.View()
				ctx = adapter.ContextWithRuntimeLease(ctx, current)
			}
		}
	}
	// The same resolver may serve an older lease and a new timeout concurrently.
	if options.Timeout == 0 {
		if view, ok := admitted.(interface{ RuntimeDNSQueryTimeout() time.Duration }); ok {
			options.Timeout = view.RuntimeDNSQueryTimeout()
		}
	}
	ruleSetRouter := r.ruleSetRouter(ctx)
	if preparation.RuleSetOwner != nil && options.Transport == nil && options.Policy == "" {
		// DNS rules can read the staged route leaf without admitting its
		// unpublished view into shared DNS transports or their connection pools.
		rules, err := preparation.RuleSetOwner.Acquire()
		if err != nil {
			return nil, nil, nil, err
		}
		defer rules.Release()
		ctx = adapter.ContextWithRuntimeResourceLease(ctx, rules)
		ruleSetRouter = preparation.RuleSetRouter
	}
	ctx, release, err := adapter.AcquireRuntimeOperation(ctx, r.runtimeResource)
	return ctx, release, ruleSetRouter, err
}

func defaultRuleNeedsLegacyDNSModeFromAddressFilter(rule option.DefaultDNSRule) bool {
	if rule.RuleSetIPCIDRAcceptEmpty { //nolint:staticcheck
		return true
	}
	return !rule.MatchResponse.IsEnabled() && (rule.IPAcceptAny || len(rule.IPCIDR) > 0 || rule.IPIsPrivate)
}

func hasResponseMatchFields(rule option.DefaultDNSRule) bool {
	return rule.ResponseClass != "" || rule.ResponseRcode != nil ||
		len(rule.ResponseAnswer) > 0 ||
		len(rule.ResponseNs) > 0 ||
		len(rule.ResponseExtra) > 0
}

func defaultRuleDisablesLegacyDNSMode(rule option.DefaultDNSRule) bool {
	return rule.MatchResponse.IsEnabled() ||
		hasResponseMatchFields(rule) ||
		rule.Action == C.RuleActionTypeEvaluate ||
		rule.Action == C.RuleActionTypeRespond ||
		rule.IPVersion > 0 ||
		len(rule.QueryType) > 0
}

type dnsRuleModeFlags struct {
	disabled           bool
	needed             bool
	neededFromStrategy bool
}

func (f *dnsRuleModeFlags) merge(other dnsRuleModeFlags) {
	f.disabled = f.disabled || other.disabled
	f.needed = f.needed || other.needed
	f.neededFromStrategy = f.neededFromStrategy || other.neededFromStrategy
}

func resolveLegacyDNSMode(router adapter.Router, rules []option.DNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) (bool, dnsRuleModeFlags, error) {
	flags, err := dnsRuleModeRequirements(router, rules, metadataOverrides)
	if err != nil {
		return false, flags, err
	}
	if flags.disabled && flags.neededFromStrategy {
		return false, flags, E.New(deprecated.OptionLegacyDNSRuleStrategy.MessageWithLink())
	}
	if flags.disabled {
		return false, flags, nil
	}
	return flags.needed, flags, nil
}

func dnsRuleModeRequirements(router adapter.Router, rules []option.DNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) (dnsRuleModeFlags, error) {
	var flags dnsRuleModeFlags
	for i, rule := range rules {
		ruleFlags, err := dnsRuleModeRequirementsInRule(router, rule, metadataOverrides)
		if err != nil {
			return dnsRuleModeFlags{}, E.Cause(err, "dns rule[", i, "]")
		}
		flags.merge(ruleFlags)
	}
	return flags, nil
}

func dnsRuleModeRequirementsInRule(router adapter.Router, rule option.DNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) (dnsRuleModeFlags, error) {
	switch rule.Type {
	case "", C.RuleTypeDefault:
		return dnsRuleModeRequirementsInDefaultRule(router, rule.DefaultOptions, metadataOverrides)
	case C.RuleTypeLogical:
		flags := dnsRuleModeFlags{
			disabled: dnsRuleActionType(rule) == C.RuleActionTypeEvaluate ||
				dnsRuleActionType(rule) == C.RuleActionTypeRespond ||
				dnsRuleActionDisablesLegacyDNSMode(rule.LogicalOptions.DNSRuleAction),
			neededFromStrategy: dnsRuleActionHasStrategy(rule.LogicalOptions.DNSRuleAction),
		}
		flags.needed = flags.neededFromStrategy
		for i, subRule := range rule.LogicalOptions.Rules {
			subFlags, err := dnsRuleModeRequirementsInRule(router, subRule, metadataOverrides)
			if err != nil {
				return dnsRuleModeFlags{}, E.Cause(err, "sub rule[", i, "]")
			}
			flags.merge(subFlags)
		}
		return flags, nil
	default:
		return dnsRuleModeFlags{}, nil
	}
}

func dnsRuleModeRequirementsInDefaultRule(router adapter.Router, rule option.DefaultDNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) (dnsRuleModeFlags, error) {
	flags := dnsRuleModeFlags{
		disabled:           defaultRuleDisablesLegacyDNSMode(rule) || dnsRuleActionDisablesLegacyDNSMode(rule.DNSRuleAction),
		neededFromStrategy: dnsRuleActionHasStrategy(rule.DNSRuleAction),
	}
	flags.needed = defaultRuleNeedsLegacyDNSModeFromAddressFilter(rule) || flags.neededFromStrategy
	if len(rule.RuleSet) == 0 {
		return flags, nil
	}
	if router == nil {
		return dnsRuleModeFlags{}, E.New("router service not found")
	}
	for _, tag := range rule.RuleSet {
		metadata, err := lookupDNSRuleSetMetadata(router, tag, metadataOverrides)
		if err != nil {
			return dnsRuleModeFlags{}, err
		}
		// ip_version is not a headless-rule item, so ContainsIPVersionRule is intentionally absent.
		flags.disabled = flags.disabled || metadata.ContainsDNSQueryTypeRule
		if !rule.RuleSetIPCIDRMatchSource && metadata.ContainsIPCIDRRule {
			flags.needed = true
		}
	}
	return flags, nil
}

func lookupDNSRuleSetMetadata(router adapter.Router, tag string, metadataOverrides map[string]adapter.RuleSetMetadata) (adapter.RuleSetMetadata, error) {
	if metadataOverrides != nil {
		if metadata, loaded := metadataOverrides[tag]; loaded {
			return metadata, nil
		}
	}
	ruleSet, loaded := router.RuleSet(tag)
	if !loaded {
		return adapter.RuleSetMetadata{}, E.New("rule-set not found: ", tag)
	}
	return ruleSet.Metadata(), nil
}

type dnsRuleResponseUse struct {
	needsAnonymous bool
	referencedTags []string
}

func validateLegacyDNSModeDisabledRules(router adapter.Router, rules []option.DNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) ([]string, error) {
	var (
		warnings               []string
		seenAnonymousEvaluate  bool
		seenRace               bool
		definedTags            = make(map[string]bool)
		definedTagOrder        []string
		referencedTags         = make(map[string]bool)
		lastAnonymousEvaluate  = -1
		anonymousReadSinceLast bool
	)
	for i, rule := range rules {
		use, err := validateLegacyDNSModeDisabledRuleTree(router, rule, metadataOverrides)
		if err != nil {
			return nil, E.Cause(err, "validate dns rule[", i, "]")
		}
		if dnsRuleActionSpeculative(rule) && !seenRace {
			warnings = append(warnings, F.ToString("dns rule[", i, "]: `speculative` has no effect without a preceding `race` rule"))
		}
		if dnsRuleRace(rule) {
			seenRace = true
		}
		if use.needsAnonymous {
			if !seenAnonymousEvaluate {
				if len(definedTagOrder) > 0 {
					return nil, E.New("dns rule[", i, "]: response-based matching requires a preceding evaluate action without `tag`; use `match_response` with an evaluate tag to reference a tagged result")
				}
				return nil, E.New("dns rule[", i, "]: response-based matching requires a preceding evaluate action")
			}
			anonymousReadSinceLast = true
		}
		for _, tag := range use.referencedTags {
			if !definedTags[tag] {
				return nil, E.New("dns rule[", i, "]: undefined evaluate tag: ", tag)
			}
			referencedTags[tag] = true
		}
		if dnsRuleActionType(rule) == C.RuleActionTypeEvaluate {
			tag := dnsRuleActionEvaluateTag(rule)
			if tag == "" {
				if lastAnonymousEvaluate >= 0 && !anonymousReadSinceLast {
					warnings = append(warnings, F.ToString("dns rule[", lastAnonymousEvaluate, "]: evaluated response is overwritten by dns rule[", i, "] before any use"))
				}
				seenAnonymousEvaluate = true
				lastAnonymousEvaluate = i
				anonymousReadSinceLast = false
			} else {
				if definedTags[tag] {
					return nil, E.New("dns rule[", i, "]: duplicate evaluate tag: ", tag)
				}
				definedTags[tag] = true
				definedTagOrder = append(definedTagOrder, tag)
			}
		}
	}
	for _, tag := range definedTagOrder {
		if !referencedTags[tag] {
			warnings = append(warnings, F.ToString("evaluate tag is never referenced: ", tag))
		}
	}
	return warnings, nil
}

func validateRuleActionServers(rules []option.DNSRule, transportManager adapter.DNSTransportManager) error {
	if transportManager == nil {
		return nil
	}
	for i, rule := range rules {
		server := dnsRuleActionServer(rule)
		if server == "" {
			continue
		}
		transport, loaded := transportManager.Transport(server)
		if !loaded {
			return E.New("dns rule[", i, "]: server not found: ", server)
		}
		if dnsRuleActionType(rule) == C.RuleActionTypeEvaluate && transport.Type() == C.DNSTypeFakeIP {
			return E.New("dns rule[", i, "]: evaluate action cannot use fakeip server: ", server)
		}
		if dnsRuleActionType(rule) == C.RuleActionTypePredefined {
			if _, ok := transport.(adapter.DNSTransportWithNeighborLookup); !ok {
				return E.New("dns rule[", i, "]: server has no local neighbor lookup: ", server)
			}
		}
	}
	return nil
}

func validateLegacyDNSModeDisabledRuleTree(router adapter.Router, rule option.DNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) (dnsRuleResponseUse, error) {
	switch rule.Type {
	case "", C.RuleTypeDefault:
		return validateLegacyDNSModeDisabledDefaultRule(router, rule.DefaultOptions, metadataOverrides)
	case C.RuleTypeLogical:
		var use dnsRuleResponseUse
		for i, subRule := range rule.LogicalOptions.Rules {
			subUse, err := validateLegacyDNSModeDisabledRuleTree(router, subRule, metadataOverrides)
			if err != nil {
				return dnsRuleResponseUse{}, E.Cause(err, "sub rule[", i, "]")
			}
			use.needsAnonymous = use.needsAnonymous || subUse.needsAnonymous
			use.referencedTags = append(use.referencedTags, subUse.referencedTags...)
		}
		if rule.LogicalOptions.Action == C.RuleActionTypeRespond {
			if len(use.referencedTags) > 0 {
				return dnsRuleResponseUse{}, E.New("respond on a logical rule cannot bind a `match_response` tag from its sub rules; use a non-logical rule")
			}
			use.needsAnonymous = true
		}
		return use, nil
	default:
		return dnsRuleResponseUse{}, nil
	}
}

func validateLegacyDNSModeDisabledDefaultRule(router adapter.Router, rule option.DefaultDNSRule, metadataOverrides map[string]adapter.RuleSetMetadata) (dnsRuleResponseUse, error) {
	hasResponseRecords := hasResponseMatchFields(rule)
	if (hasResponseRecords || len(rule.IPCIDR) > 0 || rule.IPIsPrivate || rule.IPAcceptAny) && !rule.MatchResponse.IsEnabled() {
		return dnsRuleResponseUse{}, E.New("Response Match Fields (ip_cidr, ip_is_private, ip_accept_any, response_rcode, response_answer, response_ns, response_extra) require match_response to be enabled")
	}
	// rule_set entries are only rejected when every referenced set is pure-IP;
	// mixed sets still fall through because their non-IP branches remain matchable
	// before a DNS response is available.
	if !rule.MatchResponse.IsEnabled() && len(rule.RuleSet) > 0 {
		for _, tag := range rule.RuleSet {
			metadata, err := lookupDNSRuleSetMetadata(router, tag, metadataOverrides)
			if err != nil {
				return dnsRuleResponseUse{}, err
			}
			if metadata.ContainsIPCIDRRule && !metadata.ContainsNonIPCIDRRule {
				return dnsRuleResponseUse{}, E.New(deprecated.OptionLegacyDNSAddressFilter.MessageWithLink())
			}
		}
	}
	if rule.RuleSetIPCIDRAcceptEmpty { //nolint:staticcheck
		return dnsRuleResponseUse{}, E.New(deprecated.OptionRuleSetIPCIDRAcceptEmpty.MessageWithLink())
	}
	var use dnsRuleResponseUse
	if rule.MatchResponse.IsEnabled() {
		if responseTag := rule.MatchResponse.ResponseTag(); responseTag != "" {
			use.referencedTags = append(use.referencedTags, responseTag)
		} else {
			use.needsAnonymous = true
		}
	}
	if rule.Action == C.RuleActionTypeRespond && rule.RespondOptions.Mode != "fallback" && rule.MatchResponse.ResponseTag() == "" {
		use.needsAnonymous = true
	}
	return use, nil
}

func dnsRuleActionDisablesLegacyDNSMode(action option.DNSRuleAction) bool {
	if action.Race {
		return true
	}
	switch action.Action {
	case "", C.RuleActionTypeRoute:
		return action.RouteOptions.DisableOptimisticCache || action.RouteOptions.Speculative
	case C.RuleActionTypeEvaluate:
		return action.EvaluateOptions.DisableOptimisticCache || action.EvaluateOptions.Speculative
	case C.RuleActionTypeRouteOptions:
		return action.RouteOptionsOptions.DisableOptimisticCache
	default:
		return false
	}
}

func dnsRuleActionHasStrategy(action option.DNSRuleAction) bool {
	switch action.Action {
	case "", C.RuleActionTypeRoute:
		return C.DomainStrategy(action.RouteOptions.Strategy) != C.DomainStrategyAsIS
	case C.RuleActionTypeEvaluate:
		return C.DomainStrategy(action.EvaluateOptions.Strategy) != C.DomainStrategyAsIS
	case C.RuleActionTypeRouteOptions:
		return C.DomainStrategy(action.RouteOptionsOptions.Strategy) != C.DomainStrategyAsIS
	default:
		return false
	}
}

func dnsRuleActionType(rule option.DNSRule) string {
	switch rule.Type {
	case "", C.RuleTypeDefault:
		if rule.DefaultOptions.Action == "" {
			return C.RuleActionTypeRoute
		}
		return rule.DefaultOptions.Action
	case C.RuleTypeLogical:
		if rule.LogicalOptions.Action == "" {
			return C.RuleActionTypeRoute
		}
		return rule.LogicalOptions.Action
	default:
		return ""
	}
}

func dnsRuleActionServer(rule option.DNSRule) string {
	var action option.DNSRuleAction
	switch rule.Type {
	case "", C.RuleTypeDefault:
		action = rule.DefaultOptions.DNSRuleAction
	case C.RuleTypeLogical:
		action = rule.LogicalOptions.DNSRuleAction
	}
	switch action.Action {
	case C.RuleActionTypeEvaluate:
		return action.EvaluateOptions.Server
	case C.RuleActionTypePredefined:
		return action.PredefinedOptions.NeighborServer
	default:
		return action.RouteOptions.Server
	}
}

func dnsRuleActionEvaluateTag(rule option.DNSRule) string {
	switch rule.Type {
	case "", C.RuleTypeDefault:
		return rule.DefaultOptions.EvaluateOptions.Tag
	case C.RuleTypeLogical:
		return rule.LogicalOptions.EvaluateOptions.Tag
	default:
		return ""
	}
}

func dnsRuleActionSpeculative(rule option.DNSRule) bool {
	switch rule.Type {
	case "", C.RuleTypeDefault:
		if dnsRuleActionType(rule) == C.RuleActionTypeEvaluate {
			return rule.DefaultOptions.EvaluateOptions.Speculative
		}
		return rule.DefaultOptions.RouteOptions.Speculative
	case C.RuleTypeLogical:
		if dnsRuleActionType(rule) == C.RuleActionTypeEvaluate {
			return rule.LogicalOptions.EvaluateOptions.Speculative
		}
		return rule.LogicalOptions.RouteOptions.Speculative
	default:
		return false
	}
}

func dnsRuleRace(rule option.DNSRule) bool {
	switch rule.Type {
	case "", C.RuleTypeDefault:
		return rule.DefaultOptions.Race
	case C.RuleTypeLogical:
		return rule.LogicalOptions.Race
	default:
		return false
	}
}

// StopRuntimeProducers seals refresh roots without joining from a callback.
// Foreign-lineage calls are covered by the receiving resource, not this Wait.
func (r *Router) StopRuntimeProducers() {
	if client, ok := r.client.(*Client); ok {
		client.stopBackgroundRefreshes()
	}
}

func (r *Router) WaitRuntimeProducers(ctx context.Context) error {
	if client, ok := r.client.(*Client); ok {
		return client.waitBackgroundRefreshes(ctx)
	}
	return nil
}

package route

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
)

// ConfigureInitialRuntime makes OS/process resources Box-owned from their first
// allocation. Immutable rule-set versions remain owned by the graph scope.
func (r *Router) ConfigureInitialRuntime(stable *adapter.Scope) {
	r.runtimePlatformScope = stable
	r.immutableRuleSets = true
}

// BorrowRuntimePlatform is called before candidate Start. The Box must retain
// the stable platform owner through the candidate's actual lifetime.
func (r *Router) BorrowRuntimePlatform(initial *Router) {
	r.runtimeLeaf = true
	r.immutableRuleSets = true
	r.processSearcher = initial.processSearcher
	r.processCache = initial.processCache
	r.neighborResolver = initial.neighborResolver
}

type RuntimeRequirements struct {
	Process        bool
	Neighbor       bool
	WIFI           bool
	DHCPLeaseFiles []string
}

// RuntimeDNSRuleSetTags includes references inside logical and mode-scoped rules.
func RuntimeDNSRuleSetTags(rules []option.DNSRule) map[string]bool {
	tags := make(map[string]bool)
	hasDNSRule(rules, func(rule option.DefaultDNSRule) bool {
		for _, tag := range rule.RuleSet {
			tags[tag] = true
		}
		return false
	})
	return tags
}

func RuntimeRequirementsFor(ctx context.Context, options option.RouteOptions, dns option.DNSOptions) RuntimeRequirements {
	result := RuntimeRequirements{
		Process:        configuredProcessFindLevel(options, dns) != process.FindLevelNone,
		Neighbor:       len(options.DHCPLeaseFiles) != 0 || options.FindNeighbor || hasRule(options.Rules, isNeighborRule) || hasDNSRule(dns.Rules, isNeighborDNSRule) || hasLocalNeighborDNSServer(dns.Servers),
		WIFI:           hasRule(options.Rules, isWIFIRule) || hasDNSRule(dns.Rules, isWIFIDNSRule),
		DHCPLeaseFiles: append([]string(nil), options.DHCPLeaseFiles...),
	}
	for _, set := range options.RuleSet {
		metadata := R.RuntimeRuleSetMetadata(set.InlineOptions.Rules)
		result.Process = result.Process || metadata.ContainsProcessOwnerRule || metadata.ContainsProcessPathRule
		result.WIFI = result.WIFI || metadata.ContainsWIFIRule
	}
	// A rule-set update cannot acquire process authority the instance lacks.
	result.Process = result.Process && !C.IsIos && !process.LookupDisabled(ctx)
	return result
}

// InitializeRuntime binds already-frozen, separately owned rule-set versions.
// Their lifecycle belongs to their resource owners, not this leaf's rule scope.
func (r *Router) InitializeRuntime(rules []option.Rule, ruleSets []adapter.RuleSet) error {
	r.runtimeRuleSetsExternal = true
	r.immutableRuleSets = true
	r.ruleSets = append([]adapter.RuleSet(nil), ruleSets...)
	r.ruleSetMap = make(map[string]adapter.RuleSet, len(ruleSets))
	for _, set := range ruleSets {
		if _, exists := r.ruleSetMap[set.Name()]; exists {
			return E.New("duplicate runtime rule-set")
		}
		r.ruleSetMap[set.Name()] = set
	}
	return r.Initialize(rules, nil)
}

// RuntimeProvisionedRequirements reports actual stable resources after initial
// startup, including platform-provided process lookup that does not require a
// find_process flag (Android). It never provisions resources during Plan.
func (r *Router) RuntimeProvisionedRequirements(requested RuntimeRequirements) RuntimeRequirements {
	requested.Process = r.processSearcher != nil
	requested.Neighbor = r.neighborResolver != nil
	requested.WIFI = r.network != nil && r.network.NeedWIFIState()
	if !requested.Neighbor {
		requested.DHCPLeaseFiles = nil
	}
	return requested
}

// The platform resource is declared in the same graph closure as every rule
// and local DNS consumer. Its owner outlives retained native lookups.
func (r *Router) ConfigureRuntimePlatform(platform *RuntimePlatform) { r.runtimePlatform = platform }

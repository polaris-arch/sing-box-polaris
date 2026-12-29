package rule

import (
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

var _ RuleItem = (*RuleSetItem)(nil)

type RuleSetItem struct {
	router            adapter.Router
	tagList           []string
	setList           []adapter.RuleSet
	ipCidrMatchSource bool
	ipCidrAcceptEmpty bool
	closed            bool
}

func NewRuleSetItem(router adapter.Router, tagList []string, ipCIDRMatchSource bool, ipCidrAcceptEmpty bool) *RuleSetItem {
	return &RuleSetItem{
		router:            router,
		tagList:           tagList,
		ipCidrMatchSource: ipCIDRMatchSource,
		ipCidrAcceptEmpty: ipCidrAcceptEmpty,
	}
}

func (r *RuleSetItem) Start() error {
	_ = r.Close()
	setList := make([]adapter.RuleSet, 0, len(r.tagList))
	for _, tag := range r.tagList {
		ruleSet, loaded := r.router.RuleSet(tag)
		if !loaded {
			return E.New("rule-set not found: ", tag)
		}
		setList = append(setList, ruleSet)
	}
	for _, ruleSet := range setList {
		ruleSet.IncRef()
	}
	r.setList = setList
	r.closed = false
	return nil
}

func (r *RuleSetItem) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	for _, ruleSet := range r.setList {
		ruleSet.DecRef()
	}
	return nil
}

func (r *RuleSetItem) current(metadata *adapter.InboundContext, i int) adapter.RuleSet {
	if metadata.RuleSetRouter != nil {
		if current, loaded := metadata.RuleSetRouter.RuleSet(r.tagList[i]); loaded {
			return current
		}
	}
	return r.setList[i]
}

func (r *RuleSetItem) Match(metadata *adapter.InboundContext) bool {
	snapshot := snapshotRuleMatch(metadata)
	for i := range r.setList {
		ruleSet := r.current(metadata, i)
		r.prepareNestedMatch(metadata)
		if ruleSet.Match(metadata) {
			snapshot.restore(metadata)
			return true
		}
	}
	snapshot.restore(metadata)
	return false
}

func (r *RuleSetItem) matchWithOuterGroups(metadata *adapter.InboundContext, outerGroups ruleGroupMatch) bool {
	outerDone := outerGroups.done()
	var result ruleMatchResult
	snapshot := snapshotRuleMatch(metadata)
	for i := range r.setList {
		ruleSet := r.current(metadata, i)
		r.prepareNestedMatch(metadata)
		var pinned *ruleSetSnapshot
		if provider, ok := ruleSet.(ruleSetSnapshotProvider); ok {
			pinned = snapshotForMatch(metadata, provider)
		}
		var branch *DefaultHeadlessRule
		if pinned != nil {
			branch = mergeableRuleIn(pinned.rules)
		} else if provider, ok := ruleSet.(mergeableRuleProvider); ok {
			branch = provider.mergeableRule()
		}
		{
			if branch != nil {
				branchGroups, branchMatched := branch.evaluateForMerge(metadata)
				if branchMatched {
					merged := outerGroups.mergeWith(branchGroups)
					if merged.done() {
						branchDeferredGroups := metadata.DeferredIPCIDRMatchGroups &^ uint8(merged.satisfied)
						if result.addAlternative(metadata, branchDeferredGroups) {
							snapshot.restore(metadata)
							metadata.DeferredIPCIDRMatchGroups &^= uint8(merged.satisfied)
							return result.apply(metadata)
						}
					}
				}
				continue
			}
		}
		fallbackMatch := func() bool {
			if pinned != nil {
				return matchAnyHeadlessRule(pinned.rules, metadata)
			}
			return ruleSet.Match(metadata)
		}
		if outerDone && fallbackMatch() && result.addAlternative(metadata, metadata.DeferredIPCIDRMatchGroups) {
			break
		}
	}
	snapshot.restore(metadata)
	return result.apply(metadata)
}

// Use the same snapshot and group semantics as matchWithOuterGroups. A set
// can contain port or owner predicates even if the referring rule has none.
func (r *RuleSetItem) dnsFallbackUncertain(target *adapter.InboundContext, outer ruleGroupMatch, incomplete bool) bool {
	// A definite alternative decides the whole OR even when an earlier
	// alternative would require a port or process that DNS cannot see.
	uncertain := false
	for i := range r.setList {
		set, ok := r.current(target, i).(ruleSetSnapshotProvider)
		if !ok {
			return true
		}
		pinned := snapshotForMatch(target, set)
		if !incomplete && !pinned.socketScoped && len(r.setList) == 1 {
			return false
		}
		rules := pinned.rules
		r.prepareNestedMatch(target)
		if branch := mergeableRuleIn(rules); branch != nil {
			probe, missing := branch.dnsFallbackProbe(target)
			groups, matched := probe.evaluateForMerge(target)
			if matched && outer.mergeWith(groups).done() {
				if !incomplete && !missing {
					return false
				}
				uncertain = true
			}
		} else if outer.done() {
			for _, child := range rules {
				target.ResetRuleMatchCache()
				if pinned.socketScoped && DNSFallbackUncertain(child, target) {
					uncertain = true
				} else if child.Match(target) {
					return incomplete
				}
			}
		}
	}
	return uncertain
}

func (r *RuleSetItem) prepareNestedMatch(metadata *adapter.InboundContext) {
	metadata.ResetRuleMatchCache()
	metadata.IPCIDRMatchSource = r.ipCidrMatchSource
	metadata.IPCIDRAcceptEmpty = r.ipCidrAcceptEmpty
}

type mergeableRuleProvider interface {
	mergeableRule() *DefaultHeadlessRule
}

func mergeableRuleIn(rules []adapter.HeadlessRule) *DefaultHeadlessRule {
	if len(rules) != 1 {
		return nil
	}
	rule, isDefault := rules[0].(*DefaultHeadlessRule)
	if !isDefault || rule.invert || rule.ruleSetItem != nil {
		return nil
	}
	return rule
}

func matchAnyHeadlessRule(rules []adapter.HeadlessRule, metadata *adapter.InboundContext) bool {
	var result ruleMatchResult
	snapshot := snapshotRuleMatch(metadata)
	for _, rule := range rules {
		metadata.ResetRuleMatchCache()
		if rule.Match(metadata) && result.addAlternative(metadata, metadata.DeferredIPCIDRMatchGroups) {
			break
		}
	}
	snapshot.restore(metadata)
	return result.apply(metadata)
}

func (r *RuleSetItem) ContainsDestinationIPCIDRRule() bool {
	if r.ipCidrMatchSource {
		return false
	}
	return common.Any(r.setList, func(ruleSet adapter.RuleSet) bool {
		return ruleSet.Metadata().ContainsIPCIDRRule
	})
}

func (r *RuleSetItem) String() string {
	if len(r.tagList) == 1 {
		return F.ToString("rule_set=", r.tagList[0])
	} else {
		return F.ToString("rule_set=[", strings.Join(r.tagList, " "), "]")
	}
}

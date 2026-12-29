package rule

import (
	"context"
	"io"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	F "github.com/sagernet/sing/common/format"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type abstractDefaultRule struct {
	androidPlatformOwner    bool
	processLookupDisabled   bool
	items                   []RuleItem
	sourceAddressItems      []RuleItem
	sourcePortItems         []RuleItem
	destinationAddressItems []RuleItem
	destinationIPCIDRItems  []RuleItem
	destinationPortItems    []RuleItem
	allItems                []RuleItem
	ruleSetItem             *RuleSetItem
	invert                  bool
	action                  adapter.RuleAction
}

func (r *abstractDefaultRule) Type() string {
	return C.RuleTypeDefault
}

func (r *abstractDefaultRule) Start() error {
	for _, item := range r.allItems {
		if starter, isStarter := item.(interface {
			Start() error
		}); isStarter {
			err := starter.Start()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *abstractDefaultRule) Close() error {
	for _, item := range r.allItems {
		err := common.Close(item)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *abstractDefaultRule) Match(metadata *adapter.InboundContext) bool {
	if len(r.allItems) == 0 {
		return true
	}
	if r.invert {
		metadata.OwnerPredicateInverted = !metadata.OwnerPredicateInverted
		defer func() { metadata.OwnerPredicateInverted = !metadata.OwnerPredicateInverted }()
	}
	matched := r.matchInner(metadata)
	if r.invert {
		if !matched {
			metadata.DeferredIPCIDRMatchGroups = 0
			metadata.OwnerPredicateUnknown = false
			return true
		}
		return metadata.DeferredIPCIDRMatchGroups != 0
	}
	return matched
}

// DNSFallbackUncertain reports a routing decision that still needs the
// client's port or owner. Never substitute the resolver's own socket tuple.
func DNSFallbackUncertain(rule adapter.HeadlessRule, target *adapter.InboundContext) bool {
	checker, ok := rule.(interface {
		dnsFallbackUncertain(*adapter.InboundContext) bool
	})
	return ok && checker.dnsFallbackUncertain(target)
}

// IsQUICRejection recognizes the UDP/443 guard that leaves TCP available.
// Actual flow matching still rejects the datagram. Explicit blocks use NoDrop.
func IsQUICRejection(rule adapter.Rule) bool {
	reject, ok := rule.Action().(*RuleActionReject)
	return ok && !reject.NoDrop && reject.Method == C.RuleActionRejectMethodDefault && quicOnly(rule)
}

func quicOnly(rule adapter.HeadlessRule) bool {
	switch r := rule.(type) {
	case *LogicalRule:
		return !r.invert && r.mode == C.LogicalTypeAnd && slices.ContainsFunc(r.rules, quicOnly)
	case *DefaultRule:
		if r.invert || r.ruleSetItem != nil || len(r.destinationPortItems) != 1 {
			return false
		}
		port, ok := r.destinationPortItems[0].(*PortItem)
		if !ok || len(port.ports) != 1 || port.ports[0] != 443 {
			return false
		}
		for _, item := range r.items {
			if network, ok := item.(*NetworkItem); ok {
				return len(network.networks) == 1 && network.networks[0] == N.NetworkUDP
			}
		}
	}
	return false
}

func (r *abstractDefaultRule) dnsFallbackProbe(target *adapter.InboundContext) (abstractDefaultRule, bool) {
	probe := *r
	missing := func(item RuleItem) bool {
		return isOwnerPredicate(item) && (target.ProcessInfo == nil || r.ownerDataMissing(item, target))
	}
	incomplete := slices.ContainsFunc(r.items, missing)
	if incomplete {
		probe.items = slices.DeleteFunc(slices.Clone(r.items), missing)
	}
	probe.sourcePortItems, probe.destinationPortItems = nil, nil
	return probe, incomplete || len(r.sourcePortItems) != 0 || len(r.destinationPortItems) != 0
}

func (r *abstractDefaultRule) dnsFallbackUncertain(target *adapter.InboundContext) bool {
	probe, incomplete := r.dnsFallbackProbe(target)
	copy := *target
	if r.ruleSetItem == nil {
		return incomplete && probe.matchInner(&copy)
	}
	outer, ok := probe.evaluateForMerge(&copy)
	if !ok {
		return false
	}
	return r.ruleSetItem.dnsFallbackUncertain(&copy, outer, incomplete)
}

func (r *abstractLogicalRule) dnsFallbackUncertain(target *adapter.InboundContext) bool {
	uncertain := false
	for _, child := range r.rules {
		if DNSFallbackUncertain(child, target) {
			uncertain = true
			continue
		}
		copy := *target
		if child.Match(&copy) != (r.mode == C.LogicalTypeAnd) {
			return false
		}
	}
	return uncertain
}

func (r *abstractDefaultRule) matchInner(metadata *adapter.InboundContext) bool {
	groups := r.evaluateGroups(metadata)
	if !r.matchItems(metadata) {
		return false
	}
	if r.ruleSetItem != nil {
		return r.ruleSetItem.matchWithOuterGroups(metadata, groups)
	}
	return groups.done()
}

func (r *abstractDefaultRule) evaluateForMerge(metadata *adapter.InboundContext) (ruleGroupMatch, bool) {
	groups := r.evaluateGroups(metadata)
	if !r.matchItems(metadata) {
		return ruleGroupMatch{}, false
	}
	return groups, true
}

func (r *abstractDefaultRule) matchItems(metadata *adapter.InboundContext) bool {
	for _, item := range r.items {
		unavailable := r.processLookupDisabled && isOwnerPredicate(item)
		if !unavailable && item.Match(metadata) {
			continue
		}
		// An unknown owner condition cannot establish its own negation.
		if metadata.OwnerPredicateInverted && (unavailable || r.ownerDataMissing(item, metadata)) {
			metadata.OwnerPredicateUnknown = true
			continue
		}
		return false
	}
	return true
}

func isOwnerPredicate(item RuleItem) bool {
	switch item.(type) {
	case *ProcessItem, *ProcessPathItem, *ProcessPathRegexItem, *PackageNameItem, *PackageNameRegexItem, *UserIdItem, *UserItem:
		return true
	default:
		return false
	}
}

func usesAndroidPlatformOwner(ctx context.Context) bool {
	if !C.IsAndroid {
		return false
	}
	platform := service.FromContext[adapter.PlatformInterface](ctx)
	return platform != nil && platform.UsePlatformConnectionOwnerFinder()
}

func (r *abstractDefaultRule) ownerDataMissing(item RuleItem, metadata *adapter.InboundContext) bool {
	owner := metadata.ProcessInfo
	if !C.IsIos && !C.IsAndroid {
		// A failed local lookup or a UID alone says nothing about the executable.
		// Preserve normal inversion for forwarded traffic without a local lookup.
		localUDP := C.IsLinux && metadata.Network == N.NetworkUDP && metadata.ProcessLookupLevel != adapter.ProcessLookupNone
		switch item.(type) {
		case *ProcessItem, *ProcessPathItem, *ProcessPathRegexItem:
			return metadata.ProcessLookupLevel != adapter.ProcessLookupNone && (owner == nil || len(owner.ProcessPaths) == 0)
		// A local Linux UDP lookup can fail or return no common UID.
		case *UserIdItem:
			return localUDP && (owner == nil || owner.UserId == -1)
		case *UserItem:
			return localUDP && (owner == nil || owner.UserName == "")
		}
		return false
	}
	if C.IsAndroid && !r.androidPlatformOwner {
		return false
	}
	switch matcher := item.(type) {
	case *ProcessItem, *ProcessPathRegexItem:
		return owner == nil || len(owner.ProcessPaths) == 0
	case *PackageNameItem, *PackageNameRegexItem:
		return owner == nil || len(owner.PackageNames) == 0
	case *UserIdItem:
		return owner == nil || owner.UserId == -1
	case *UserItem:
		return owner == nil || owner.UserName == ""
	case *ProcessPathItem:
		if owner == nil {
			return true
		}
		// Android also accepts exact package names as path aliases. After a
		// miss, each candidate needs evidence from its own source.
		return matcher.hasFilePath && len(owner.ProcessPaths) == 0 ||
			matcher.hasPackageAlias && len(owner.PackageNames) == 0
	}
	return false
}

func (r *abstractDefaultRule) destinationIPCIDRMatchesSource(metadata *adapter.InboundContext) bool {
	return metadata.IPCIDRMatchSource && len(r.destinationIPCIDRItems) > 0
}

func (r *abstractDefaultRule) destinationIPCIDRMatchesDestination(metadata *adapter.InboundContext) bool {
	return !metadata.IgnoreDestinationIPCIDRMatch && !metadata.IPCIDRMatchSource && len(r.destinationIPCIDRItems) > 0
}

func (r *abstractDefaultRule) evaluateGroups(metadata *adapter.InboundContext) ruleGroupMatch {
	var groups ruleGroupMatch
	if len(r.sourceAddressItems) > 0 {
		groups.required |= ruleMatchSourceAddress
		if matchAnyItem(r.sourceAddressItems, metadata) {
			groups.satisfied |= ruleMatchSourceAddress
		}
	}
	if r.destinationIPCIDRMatchesSource(metadata) {
		groups.required |= ruleMatchSourceAddress
		if !groups.satisfied.has(ruleMatchSourceAddress) && matchAnyItem(r.destinationIPCIDRItems, metadata) {
			groups.satisfied |= ruleMatchSourceAddress
		}
	}
	if len(r.sourcePortItems) > 0 {
		groups.required |= ruleMatchSourcePort
		if matchAnyItem(r.sourcePortItems, metadata) {
			groups.satisfied |= ruleMatchSourcePort
		}
	}
	if len(r.destinationAddressItems) > 0 {
		groups.required |= ruleMatchDestinationAddress
		if matchAnyItem(r.destinationAddressItems, metadata) {
			groups.satisfied |= ruleMatchDestinationAddress
		}
	}
	if r.destinationIPCIDRMatchesDestination(metadata) {
		groups.required |= ruleMatchDestinationAddress
		if !groups.satisfied.has(ruleMatchDestinationAddress) && matchAnyItem(r.destinationIPCIDRItems, metadata) {
			groups.satisfied |= ruleMatchDestinationAddress
		}
	}
	if len(r.destinationPortItems) > 0 {
		groups.required |= ruleMatchDestinationPort
		if matchAnyItem(r.destinationPortItems, metadata) {
			groups.satisfied |= ruleMatchDestinationPort
		}
	}
	if metadata.IgnoreDestinationIPCIDRMatch && !metadata.IPCIDRMatchSource && len(r.destinationIPCIDRItems) > 0 {
		// A mixed destination group can still match by IP after a domain miss.
		_, fallback := metadata.RuleSetRouter.(*DNSFallbackRuleSets)
		if fallback && !r.mayMatchIPVersion(metadata.IPVersion) {
			groups.required |= ruleMatchDestinationAddress
			return groups
		}
		if len(r.destinationAddressItems) == 0 || (fallback && !groups.satisfied.has(ruleMatchDestinationAddress)) {
			groups.required &^= ruleMatchDestinationAddress
			metadata.DeferredIPCIDRMatchGroups |= uint8(ruleMatchDestinationAddress)
		}
	}
	return groups
}

func (r *abstractDefaultRule) mayMatchIPVersion(version uint8) bool {
	for _, item := range r.destinationIPCIDRItems {
		cidr, ok := item.(*IPCIDRItem)
		if !ok || (version != 4 && version != 6) ||
			(version == 4 && len(cidr.ipSet.Ranges4()) != 0) ||
			(version == 6 && len(cidr.ipSet.Ranges6()) != 0) {
			return true
		}
	}
	return false
}

func (r *abstractDefaultRule) Action() adapter.RuleAction {
	return r.action
}

func (r *abstractDefaultRule) String() string {
	if !r.invert {
		return strings.Join(F.MapToString(r.allItems), " ")
	} else {
		return "!(" + strings.Join(F.MapToString(r.allItems), " ") + ")"
	}
}

type abstractLogicalRule struct {
	rules  []adapter.HeadlessRule
	mode   string
	invert bool
	action adapter.RuleAction
}

func (r *abstractLogicalRule) Type() string {
	return C.RuleTypeLogical
}

func (r *abstractLogicalRule) Start() error {
	for _, rule := range common.FilterIsInstance(r.rules, func(it adapter.HeadlessRule) (interface {
		Start() error
	}, bool,
	) {
		rule, loaded := it.(interface {
			Start() error
		})
		return rule, loaded
	}) {
		err := rule.Start()
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *abstractLogicalRule) Close() error {
	for _, rule := range common.FilterIsInstance(r.rules, func(it adapter.HeadlessRule) (io.Closer, bool) {
		rule, loaded := it.(io.Closer)
		return rule, loaded
	}) {
		err := rule.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *abstractLogicalRule) Match(metadata *adapter.InboundContext) bool {
	if r.invert {
		metadata.OwnerPredicateInverted = !metadata.OwnerPredicateInverted
		defer func() { metadata.OwnerPredicateInverted = !metadata.OwnerPredicateInverted }()
	}
	var result ruleMatchResult
	snapshot := snapshotRuleMatch(metadata)
	if r.mode == C.LogicalTypeAnd {
		result.matched = true
		for _, rule := range r.rules {
			metadata.ResetRuleCache()
			if !rule.Match(metadata) {
				result.matched = false
				break
			}
			result.deferredGroups |= metadata.DeferredIPCIDRMatchGroups
			result.ownerUnknown = result.ownerUnknown || metadata.OwnerPredicateUnknown
		}
	} else {
		for _, rule := range r.rules {
			metadata.ResetRuleCache()
			if rule.Match(metadata) && result.addAlternative(metadata, metadata.DeferredIPCIDRMatchGroups) {
				break
			}
		}
	}
	snapshot.restore(metadata)
	result.apply(metadata)
	if r.invert {
		return !result.matched || result.deferredGroups != 0
	}
	return result.matched
}

func (r *abstractLogicalRule) Action() adapter.RuleAction {
	return r.action
}

func (r *abstractLogicalRule) String() string {
	var op string
	switch r.mode {
	case C.LogicalTypeAnd:
		op = "&&"
	case C.LogicalTypeOr:
		op = "||"
	}
	if !r.invert {
		return strings.Join(F.MapToString(r.rules), " "+op+" ")
	} else {
		return "!(" + strings.Join(F.MapToString(r.rules), " "+op+" ") + ")"
	}
}

func matchAnyItem(items []RuleItem, metadata *adapter.InboundContext) bool {
	return common.Any(items, func(it RuleItem) bool {
		return it.Match(metadata)
	})
}

func (s ruleMatchState) has(target ruleMatchState) bool {
	return s&target != 0
}

package rule

import "github.com/sagernet/sing-box/adapter"

type ruleMatchState uint8

const (
	ruleMatchSourceAddress ruleMatchState = 1 << iota
	ruleMatchSourcePort
	ruleMatchDestinationAddress
	ruleMatchDestinationPort
)

type ruleGroupMatch struct {
	required  ruleMatchState
	satisfied ruleMatchState
}

func (g ruleGroupMatch) done() bool {
	return g.required&^g.satisfied == 0
}

func (g ruleGroupMatch) mergeWith(other ruleGroupMatch) ruleGroupMatch {
	return ruleGroupMatch{
		required:  g.required | other.required,
		satisfied: g.satisfied | other.satisfied,
	}
}

type ruleMatchSnapshot struct {
	ipCidrMatchSource         bool
	ipCidrAcceptEmpty         bool
	deferredIPCIDRMatchGroups uint8
	ownerPredicateUnknown     bool
}

func snapshotRuleMatch(metadata *adapter.InboundContext) ruleMatchSnapshot {
	return ruleMatchSnapshot{
		ipCidrMatchSource:         metadata.IPCIDRMatchSource,
		ipCidrAcceptEmpty:         metadata.IPCIDRAcceptEmpty,
		deferredIPCIDRMatchGroups: metadata.DeferredIPCIDRMatchGroups,
		ownerPredicateUnknown:     metadata.OwnerPredicateUnknown,
	}
}

func (s ruleMatchSnapshot) restore(metadata *adapter.InboundContext) {
	metadata.IPCIDRMatchSource = s.ipCidrMatchSource
	metadata.IPCIDRAcceptEmpty = s.ipCidrAcceptEmpty
	metadata.DeferredIPCIDRMatchGroups = s.deferredIPCIDRMatchGroups
	metadata.OwnerPredicateUnknown = s.ownerPredicateUnknown
}

// Only matching branches contribute to the result. A disjunction can use
// any independent match, but disproving it requires disproving every branch.
type ruleMatchResult struct {
	matched        bool
	deferredGroups uint8
	ownerUnknown   bool
}

func (r *ruleMatchResult) addAlternative(metadata *adapter.InboundContext, deferred uint8) bool {
	if !r.matched || deferred == 0 {
		r.ownerUnknown = metadata.OwnerPredicateUnknown
	} else if metadata.OwnerPredicateInverted {
		r.ownerUnknown = r.ownerUnknown || metadata.OwnerPredicateUnknown
	} else {
		r.ownerUnknown = r.ownerUnknown && metadata.OwnerPredicateUnknown
	}
	r.matched = true
	if deferred == 0 {
		r.deferredGroups = 0
		return true
	}
	r.deferredGroups |= deferred
	return false
}

func (r ruleMatchResult) apply(metadata *adapter.InboundContext) bool {
	if r.matched {
		metadata.DeferredIPCIDRMatchGroups |= r.deferredGroups
		metadata.OwnerPredicateUnknown = metadata.OwnerPredicateUnknown || r.ownerUnknown
	}
	return r.matched
}

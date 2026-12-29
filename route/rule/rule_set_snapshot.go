package rule

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
)

// Rules and all data derived from them are immutable after publication. Readers
// retain one generation, including the merge decision and its fallback match.
// This is a per-rule-set transaction, not an atomic replacement of the router.
type ruleSetSnapshot struct {
	rules        []adapter.HeadlessRule
	metadata     adapter.RuleSetMetadata
	digest       string
	revision     uint64
	socketScoped bool
}

// Pure domain or CIDR lists do not need a second walk to look for port/owner
// conditions when an encrypted client query falls back.
func socketScopedRule(rule adapter.HeadlessRule) bool {
	switch r := rule.(type) {
	case *DefaultHeadlessRule:
		return len(r.sourcePortItems)+len(r.destinationPortItems) != 0 || slices.ContainsFunc(r.items, isOwnerPredicate)
	case *LogicalHeadlessRule:
		return slices.ContainsFunc(r.rules, socketScopedRule)
	}
	return false
}

var emptyRuleSetSnapshot = &ruleSetSnapshot{}

type ruleSetPublication struct {
	access       sync.RWMutex
	reloadAccess sync.Mutex
	snapshot     atomic.Pointer[ruleSetSnapshot]
	closed       bool
	watcherState string
	lastError    string
	callbacks    list.List[adapter.RuleSetUpdateCallback]
}

func (s *ruleSetPublication) loadSnapshot() *ruleSetSnapshot {
	if p := s.snapshot.Load(); p != nil {
		return p
	}
	return emptyRuleSetSnapshot
}

func (s *ruleSetPublication) publish(rules []adapter.HeadlessRule, metadata adapter.RuleSetMetadata, digest string) ([]adapter.RuleSetUpdateCallback, error) {
	return s.publishContext(context.Background(), rules, metadata, digest)
}

func (s *ruleSetPublication) publishContext(ctx context.Context, rules []adapter.HeadlessRule, metadata adapter.RuleSetMetadata, digest string) ([]adapter.RuleSetUpdateCallback, error) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return nil, E.New("rule-set is closed")
	}
	// The cancellation linearization point belongs under the publication lock,
	// after hashing/building and any wait for readers or another update.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	old := s.loadSnapshot()
	s.snapshot.Store(&ruleSetSnapshot{rules: rules, metadata: metadata, digest: digest, revision: old.revision + 1,
		socketScoped: slices.ContainsFunc(rules, socketScopedRule)})
	s.lastError = ""
	return s.callbacks.Array(), nil
}

func (s *ruleSetPublication) recordError(err error) {
	if err == nil {
		return
	}
	s.access.Lock()
	defer s.access.Unlock()
	if !s.closed {
		s.lastError = err.Error()
	}
}

func (s *ruleSetPublication) closePublication() {
	s.access.Lock()
	defer s.access.Unlock()
	s.closed = true
	s.watcherState = "closed"
	old := s.loadSnapshot()
	// Never mutate a retired rule or slice: in-flight matches own that snapshot.
	s.snapshot.Store(&ruleSetSnapshot{metadata: old.metadata, revision: old.revision})
}

func (s *ruleSetPublication) cleanupPublication() {
	s.access.Lock()
	defer s.access.Unlock()
	old := s.loadSnapshot()
	s.snapshot.Store(&ruleSetSnapshot{metadata: old.metadata, revision: old.revision})
}

func (s *ruleSetPublication) RuleSetStatus() adapter.RuleSetLoadStatus {
	s.access.RLock()
	defer s.access.RUnlock()
	p := s.loadSnapshot()
	return adapter.RuleSetLoadStatus{ActiveDigest: p.digest, Revision: p.revision, WatcherState: s.watcherState, LastError: s.lastError, Closed: s.closed}
}

type ruleSetSnapshotProvider interface{ loadSnapshot() *ruleSetSnapshot }

// One fallback classifier compares TCP and UDP, checking each rule before
// matching it. Keep the same publication through all four reads.
type DNSFallbackRuleSets struct {
	adapter.Router
	snapshots map[ruleSetSnapshotProvider]*ruleSetSnapshot
}

func snapshotForMatch(metadata *adapter.InboundContext, set ruleSetSnapshotProvider) *ruleSetSnapshot {
	view, ok := metadata.RuleSetRouter.(*DNSFallbackRuleSets)
	if !ok {
		return set.loadSnapshot()
	}
	if pinned := view.snapshots[set]; pinned != nil {
		return pinned
	}
	if view.snapshots == nil {
		view.snapshots = make(map[ruleSetSnapshotProvider]*ruleSetSnapshot)
	}
	pinned := set.loadSnapshot()
	view.snapshots[set] = pinned
	return pinned
}

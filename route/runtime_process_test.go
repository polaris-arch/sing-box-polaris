package route

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type runtimeProcessFixture struct {
	lookup   processCacheKey
	closed   int
	closeErr error
	entered  chan struct{}
	proceed  chan struct{}
}

func (f *runtimeProcessFixture) FindProcessInfo(_ context.Context, network string, source, destination netip.AddrPort, level process.FindLevel) (*adapter.ConnectionOwner, error) {
	f.lookup = processCacheKey{Network: network, Source: source, Destination: destination, Level: level}
	if f.entered != nil {
		close(f.entered)
		<-f.proceed
	}
	owner := &adapter.ConnectionOwner{ProcessID: 42, UserId: -1}
	if level == process.FindLevelPath {
		owner.ProcessPaths = []string{"fixture"}
	}
	return owner, nil
}
func (*runtimeProcessFixture) ResetCache()    {}
func (f *runtimeProcessFixture) Close() error { f.closed++; return f.closeErr }

func TestRuntimeProcessFirstUsePrivateOwner(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(context.Background(), logger)
	initial := &Router{}
	leaf := &Router{logger: logger}
	leaf.BorrowRuntimePlatform(initial)
	fixture := &runtimeProcessFixture{}
	if err := leaf.initializeProcessSearcher(scope, func(process.Config) (process.Searcher, error) { return fixture, nil }); err != nil {
		t.Fatal(err)
	}
	if initial.processSearcher != nil || initial.processCache != nil {
		t.Fatal("private allocation mutated initial owner")
	}
	if leaf.processSearcher != fixture || leaf.processCache == nil {
		t.Fatal("private searcher/cache missing")
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	if fixture.closed != 1 {
		t.Fatal("private cleanup missing")
	}
}

func TestRuntimeProcessBorrowedOwnerNotClosed(t *testing.T) {
	fixture := &runtimeProcessFixture{}
	initial := &Router{processSearcher: fixture}
	leaf := &Router{}
	leaf.BorrowRuntimePlatform(initial)
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	if err := leaf.initializeProcessSearcher(scope, func(process.Config) (process.Searcher, error) { t.Fatal("borrowed searcher replaced"); return nil, nil }); err != nil {
		t.Fatal(err)
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	if fixture.closed != 0 {
		t.Fatal("borrower closed stable owner")
	}
}

func TestRuntimeProcessAllocationFailureDoesNotPublish(t *testing.T) {
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	defer scope.Close()
	leaf := &Router{runtimeLeaf: true}
	failure := errors.New("searcher allocation failed")
	err := leaf.initializeProcessSearcher(scope, func(process.Config) (process.Searcher, error) { return nil, failure })
	if !errors.Is(err, failure) || leaf.processSearcher != nil || leaf.processCache != nil {
		t.Fatal("failed allocation published")
	}
}

func TestRuntimeProcessQueryRetainsPrivateOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	owner, err := runtimegraph.NewResourceOwner(context.Background(), adapter.RuntimeResourceID{Incarnation: "private-process", Sequence: 1}, nil, scope.Close)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := owner.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	fixture := &runtimeProcessFixture{entered: make(chan struct{}), proceed: make(chan struct{})}
	leaf := &Router{}
	if err := leaf.initializeProcessSearcher(scope, func(process.Config) (process.Searcher, error) { return fixture, nil }); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer lease.Release()
		_, _ = leaf.findProcessInfoCached(adapter.ContextWithRuntimeResourceLease(ctx, lease), "tcp", netip.AddrPort{}, netip.AddrPort{}, process.FindLevelPath)
	}()
	select {
	case <-fixture.entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	owner.Seal()
	select {
	case <-owner.Closed():
		t.Fatal("private searcher closed during query")
	default:
	}
	close(fixture.proceed)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := owner.WaitClosed(ctx); err != nil {
		t.Fatal(err)
	}
	if fixture.closed != 1 {
		t.Fatal("private searcher did not retire")
	}
}

func TestRuntimeProcessCleanupFailureRemainsVisible(t *testing.T) {
	failure := errors.New("searcher close failed")
	fixture := &runtimeProcessFixture{closeErr: failure}
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	leaf := &Router{}
	if err := leaf.initializeProcessSearcher(scope, func(process.Config) (process.Searcher, error) { return fixture, nil }); err != nil {
		t.Fatal(err)
	}
	if err := scope.Close(); !errors.Is(err, failure) {
		t.Fatal("cleanup failure hidden", err)
	}
}

func TestProcessRequirementsFollowOwnerAvailability(t *testing.T) {
	var explicit option.RouteOptions
	explicit.FindProcess = true
	var source option.RuleSet
	var predicate option.HeadlessRule
	predicate.Type = C.RuleTypeDefault
	predicate.DefaultOptions.ProcessName = []string{"worker"}
	source.InlineOptions.Rules = []option.HeadlessRule{predicate}
	disabled := process.ContextWithLookupDisabled(context.Background())
	for _, cfg := range []option.RouteOptions{explicit, {RuleSet: []option.RuleSet{source}}} {
		if RuntimeRequirementsFor(context.Background(), cfg, option.DNSOptions{}).Process == C.IsIos {
			t.Fatal("native preparation disagrees with platform availability")
		}
		if RuntimeRequirementsFor(disabled, cfg, option.DNSOptions{}).Process {
			t.Fatal("disabled process lookup still requires native preparation")
		}
	}
	router := &Router{staticFindProcessLevel: process.FindLevelOwner}
	if router.NeedFindProcess() == C.IsIos {
		t.Fatal("unexpected explicit process lookup")
	}
	router.staticFindProcessLevel = process.FindLevelNone
	router.ruleSetFindProcessLevel.Store(uint32(process.FindLevelPath))
	if router.NeedFindProcess() == C.IsIos {
		t.Fatal("unexpected lookup after rule-set update")
	}
	if C.IsIos {
		return
	}
	// Linux rechecks a hijacked query on the current graph. A process
	// rule used only by the traffic router must not rescan the carrier.
	var traffic option.Rule
	traffic.Type = C.RuleTypeDefault
	traffic.DefaultOptions.ProcessName = []string{"worker"}
	var dnsRule option.DNSRule
	dnsRule.Type = C.RuleTypeDefault
	dnsRule.DefaultOptions.UserID = []int32{42}
	dnsRule.DefaultOptions.RuleSet = []string{"dns"}
	var dns option.DNSOptions
	dns.Rules = []option.DNSRule{dnsRule}
	cfg := option.RouteOptions{Rules: []option.Rule{traffic}}
	finder := &liveProcessFixture{}
	router = NewRouter(context.Background(), log.NewNOPFactory(), cfg, option.DNSOptions{})
	router.processSearcher = finder
	if router.findProcessLevel(false) != process.FindLevelPath || router.findProcessLevel(true) != process.FindLevelNone {
		t.Fatal("traffic conditions leaked into DNS lookups")
	}
	router = NewRouter(context.Background(), log.NewNOPFactory(), cfg, dns)
	router.processSearcher = finder
	source.Type = C.RuleSetTypeInline
	source.Tag = []string{"traffic"}
	if err := router.Initialize(nil, []option.RuleSet{source}); err != nil {
		t.Fatal(err)
	}
	router.updateRuleSetFindProcessLevel()
	if router.findProcessLevel(true) != process.FindLevelOwner {
		t.Fatal("unrelated rule set forced path lookup")
	}
	source.Tag = []string{"dns"}
	if err := router.Initialize(nil, []option.RuleSet{source}); err != nil {
		t.Fatal(err)
	}
	router.updateRuleSetFindProcessLevel()
	if router.findProcessLevel(true) != process.FindLevelPath {
		t.Fatal("DNS rule set needs the socket owner's path")
	}
	// A DNS policy can change between queries on the same UDP carrier.
	// Only a traffic predicate needs to invalidate the carrier itself.
	traffic.DefaultOptions.ProcessName = nil
	traffic.DefaultOptions.RuleSet = []string{"traffic"}
	explicit.Rules = []option.Rule{traffic}
	router = NewRouter(context.Background(), log.NewNOPFactory(), explicit, dns)
	if err := router.Initialize(nil, []option.RuleSet{source}); err != nil {
		t.Fatal(err)
	}
	router.updateRuleSetFindProcessLevel()
	if router.hasProcessRoute || router.ruleSetProcessRoute.Load() {
		t.Fatal("DNS-only process predicate or observation retired the relay")
	}
	source.Tag = []string{"traffic"}
	if err := router.Initialize(nil, []option.RuleSet{source}); err != nil {
		t.Fatal(err)
	}
	router.updateRuleSetFindProcessLevel()
	if !router.ruleSetProcessRoute.Load() {
		t.Fatal("traffic rule set needs relay owner tracking")
	}

	router = NewRouter(disabled, log.NewNOPFactory(), explicit, dns)
	if err := router.Initialize(nil, []option.RuleSet{source}); err != nil {
		t.Fatal(err)
	}
	router.updateRuleSetFindProcessLevel()
	if router.NeedFindProcess() || router.findProcessLevel(true) != process.FindLevelNone ||
		router.hasProcessRoute || router.ruleSetProcessRoute.Load() {
		t.Fatal("disabled process lookup resumed after loading a process rule set")
	}
}

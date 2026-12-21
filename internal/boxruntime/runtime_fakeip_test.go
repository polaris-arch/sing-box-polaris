package boxruntime

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	mdns "github.com/miekg/dns"
)

func runtimeFakeIPCandidate(t *testing.T, prefix string) *preparedRuntimeGraph {
	t.Helper()
	var configuration option.FakeIPDNSServerOptions
	content, err := json.Marshal(map[string]string{"inet4_range": prefix})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(content, &configuration); err != nil {
		t.Fatal(err)
	}
	server := option.DNSServerOptions{}
	server.Type = C.DNSTypeFakeIP
	server.Options = &configuration
	dns := &option.DNSOptions{}
	dns.Servers = []option.DNSServerOptions{server}
	return &preparedRuntimeGraph{options: option.Options{DNS: dns}}
}

func TestRuntimeFakeIPCandidateCannotAnswerBeforePublication(t *testing.T) {
	manager := fakeip.NewEmptyManager(context.Background(), log.NewNOPFactory().Logger())
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	instance := &Box{runtime: &runtimeCoordinator{ctx: context.Background(), fakeIP: manager}}
	prepared := runtimeFakeIPCandidate(t, "198.18.0.0/29")
	if err := instance.prepareRuntimeFakeIP(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	defer prepared.abort()
	store, err := prepared.fakeIPMigration.Borrow(netip.MustParsePrefix("198.18.0.0/29"), netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Create("before.example", false); !errors.Is(err, fakeip.ErrCandidateNotCommitted) {
		t.Fatal("candidate emitted an answer", err)
	}
	commit, err := prepared.fenceRuntimeFakeIP()
	if err != nil {
		t.Fatal(err)
	}
	defer commit.Abort()
	commit.Publish()
	if _, err := store.Create("after.example", false); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeFakeIPAbortLeavesOriginalAllocator(t *testing.T) {
	manager, err := fakeip.NewManager(context.Background(), log.NewNOPFactory().Logger(), netip.MustParsePrefix("198.18.0.0/29"), netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	old, err := manager.Borrow(netip.MustParsePrefix("198.18.0.0/29"), netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	first, err := old.Create("same.example", false)
	if err != nil {
		t.Fatal(err)
	}
	instance := &Box{runtime: &runtimeCoordinator{ctx: context.Background(), fakeIP: manager}}
	candidate := runtimeFakeIPCandidate(t, "198.19.0.0/29")
	if err := instance.prepareRuntimeFakeIP(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	candidate.abort()
	again, err := old.Create("same.example", false)
	if err != nil || again != first {
		t.Fatal("abort mutated original allocator", again, err)
	}
	removed := &preparedRuntimeGraph{}
	if err := instance.prepareRuntimeFakeIP(context.Background(), removed); err != nil {
		t.Fatal(err)
	}
	if domain, ok := manager.RecognitionStore().Lookup(first); !ok || domain != "same.example" {
		t.Fatal("removal lost old recognition")
	}
}

func runtimeClientFakeIPIPv6(t *testing.T, options option.Options) option.Options {
	t.Helper()
	// Work on detached DNS options; never mutate the active graph's pointers.
	copyDNS := *options.DNS
	copyDNS.Servers = append([]option.DNSServerOptions(nil), options.DNS.Servers...)
	for index, server := range copyDNS.Servers {
		if server.Type != C.DNSTypeFakeIP {
			continue
		}
		var configuration option.FakeIPDNSServerOptions
		if err := json.Unmarshal([]byte(`{"inet4_range":"198.18.0.0/15","inet6_range":"2001:2::/48"}`), &configuration); err != nil {
			t.Fatal(err)
		}
		copyDNS.Servers[index].Options = &configuration
	}
	options.DNS = &copyDNS
	return options
}

func TestRuntimeFakeIPProxyAnswerFamilyFollowsRoute(t *testing.T) {
	f, options := runtimeFakeIPCleanupConstruction(t, filepath.Join(t.TempDir(), "cache.db"), nil)
	options.Options = runtimeClientFakeIPIPv6(t, options.Options)
	options.Outbounds = append(options.Outbounds, option.Outbound{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}})
	options.Route.Final = "direct"
	options.DNS.ProxyIPv4Only = true
	if err := json.UnmarshalContext(f.ctx, []byte(`[{"query_type":["A","AAAA"],"server":"fakeip"}]`), &options.DNS.Rules); err != nil {
		t.Fatal(err)
	}
	runtimeFakeIPCleanupBox(t, f, options)
	if err := f.box.BindRuntimePersistenceOptions(func(RuntimeIdentity, []byte) error { return nil }, "exact_configuration_file", true); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	check := func(inbound, name string, qtype uint16, want int) {
		t.Helper()
		lease, view := f.acquire(t)
		defer lease.Release()
		ctx := adapter.ContextWithRuntimeLease(context.Background(), lease)
		ctx = adapter.WithContext(ctx, &adapter.InboundContext{InboundType: inbound})
		reply, err := view.DNSRouter().Exchange(ctx, new(mdns.Msg).SetQuestion(name, qtype), adapter.DNSQueryOptions{})
		if err != nil || reply.Rcode != mdns.RcodeSuccess || len(reply.Answer) != want {
			t.Fatalf("%s %s %d: expected %d answers, got %v (%v)", inbound, name, qtype, want, reply, err)
		}
	}
	check(C.TypeTun, "www.example.org.", mdns.TypeA, 1)
	check(C.TypeTun, "www.example.org.", mdns.TypeAAAA, 0)
	check(C.TypeTun, "direct.test.", mdns.TypeAAAA, 1)
	check(C.TypeMixed, "www.example.org.", mdns.TypeAAAA, 1)

	next := options.Options
	dns := *next.DNS
	dns.ProxyIPv4Only = false
	next.DNS = &dns
	plan, apply := runtimeClientPlan(t, f, runtimeResourceEncode(t, f, next))
	if plan.ImpactConfirmationRequired {
		t.Fatal(plan.Impacts)
	}
	if op, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", apply); err != nil || op.Active.Revision != plan.Expected.Revision+1 {
		t.Fatal(op, err)
	}
	check(C.TypeTun, "www.example.org.", mdns.TypeAAAA, 1)
}

// Same-range hot reload hands retained mappings to the next graph through the
// one Box Manager. A store_fakeip IPv6 add/remove keeps IPv4 mappings in place.
func TestRuntimeFakeIPHotReloadHandsOffMappingsInMemory(t *testing.T) {
	f, options := runtimeFakeIPCleanupConstruction(t, filepath.Join(t.TempDir(), "cache.db"), nil)
	runtimeFakeIPCleanupBox(t, f, options)
	if err := f.box.BindRuntimePersistenceOptions(func(RuntimeIdentity, []byte) error { return nil }, "exact_configuration_file", true); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	v4 := netip.MustParsePrefix("198.18.0.0/15")
	old, err := f.box.runtime.fakeIP.Borrow(v4, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	address, err := old.Create("retained.example", false)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := f.box.runtime.fakeIP.ProtectAnswer(&mdns.Msg{Answer: []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "retained.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 3600},
		A:   net.IP(address.AsSlice()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	answer.Delivered(time.Now())
	var next option.Options
	if err := json.UnmarshalContext(f.ctx, runtimeTestConfig(1080, "example.net"), &next); err != nil {
		t.Fatal(err)
	}
	next.DNS.Servers = append(next.DNS.Servers, options.DNS.Servers[len(options.DNS.Servers)-1])
	next.Experimental = options.Experimental
	encoded, err := json.MarshalContext(f.ctx, next)
	if err != nil {
		t.Fatal(err)
	}
	_, request := f.plan(t, encoded)
	op, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || op.Active.Revision != request.Expected.Revision+1 {
		t.Fatal("same-range hot reload not published", op, err)
	}
	if v4After, v6After, initialized := f.box.runtime.fakeIP.RuntimeRangeIdentity(); !initialized || v4After != v4 || v6After.IsValid() {
		t.Fatal("same-range hot reload replaced the allocator", v4After, v6After)
	}
	current, err := f.box.runtime.fakeIP.Borrow(v4, netip.Prefix{})
	if err != nil {
		t.Fatal(err)
	}
	reused, err := current.Create("retained.example", false)
	_ = current.Close()
	if err != nil || reused != address {
		t.Fatal("hot reload lost the in-memory mapping handoff", reused, err)
	}
	ipv6 := runtimeClientFakeIPIPv6(t, next)
	if problems := f.box.runtimeClientFakeIPRangeProblems(ipv6, 1); len(problems) != 0 {
		t.Fatal("store_fakeip IPv6 toggle was rejected", problems)
	}
	v6 := netip.MustParsePrefix("2001:2::/48")
	// Add then remove IPv6 under store_fakeip; the IPv4 mapping stays in place.
	for _, step := range []struct {
		options option.Options
		inet6   netip.Prefix
	}{{ipv6, v6}, {next, netip.Prefix{}}} {
		encoded, err = json.MarshalContext(f.ctx, step.options)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := f.box.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", f.identity(), encoded, nil, RuntimeClientImpactPolicyExplicit)
		if err != nil || !plan.Applicable || len(plan.Errors) != 0 {
			t.Fatal("store_fakeip IPv6 toggle was not planned as hot reload", plan, err)
		}
		op, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
		if err != nil || op.Active.Revision != plan.Expected.Revision+1 {
			t.Fatal("store_fakeip IPv6 toggle not published", op, err)
		}
		if v4After, v6After, _ := f.box.runtime.fakeIP.RuntimeRangeIdentity(); v4After != v4 || v6After != step.inet6 {
			t.Fatal("IPv6 toggle published the wrong ranges", v4After, v6After)
		}
		current, err := f.box.runtime.fakeIP.Borrow(v4, step.inet6)
		if err != nil {
			t.Fatal(err)
		}
		reused, err := current.Create("retained.example", false)
		if err != nil || reused != address {
			t.Fatal("IPv6 toggle lost the persistent IPv4 mapping", reused, err)
		}
		if step.inet6.IsValid() {
			if added, err := current.Create("added.example", true); err != nil || !v6.Contains(added) {
				t.Fatal("added IPv6 range does not allocate", added, err)
			}
		}
		_ = current.Close()
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	runtimeFakeIPCleanupAssertSuccess(t, f.box)
}

type runtimeUndoFailureCache struct{ *cachefile.CacheFile }

func (c *runtimeUndoFailureCache) FakeIPCommitFamilyChange(metadata *adapter.FakeIPMetadata, purgeIPv6 bool) (func() error, error) {
	if _, err := c.CacheFile.FakeIPCommitFamilyChange(metadata, purgeIPv6); err != nil {
		return nil, err
	}
	return func() error { return errors.New("injected undo failure") }, nil
}

// Apply joins this publication abort error into the graph fake-IP compensation
// error, which makes the receipt ABORTED_DEGRADED instead of UNAPPLIED.
func TestRuntimeFakeIPPublicationAbortReportsFailedFamilyRestore(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	physical := cachefile.New(context.Background(), logger, option.CacheFileOptions{Path: filepath.Join(t.TempDir(), "cache.db"), StoreFakeIP: true})
	scope := adapter.NewScope(context.Background(), logger)
	if err := physical.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.CacheFile](ctx, &runtimeUndoFailureCache{physical})
	manager := fakeip.NewEmptyManager(ctx, logger)
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	instance := &Box{runtime: &runtimeCoordinator{ctx: ctx, fakeIP: manager}}
	initial := runtimeFakeIPCandidate(t, "198.18.0.0/15")
	initial.initial = true
	if err := instance.prepareRuntimeFakeIP(context.Background(), initial); err != nil {
		t.Fatal(err)
	}
	if err := initial.fakeIPMigration.InitializePersistentStorage(ctx); err != nil {
		t.Fatal(err)
	}
	commit, err := initial.fenceRuntimeFakeIP()
	if err != nil {
		t.Fatal(err)
	}
	commit.Publish()
	initial.fakeIPMigration.ActivatePersistence()
	toggle := runtimeFakeIPCandidate(t, "198.18.0.0/15")
	toggle.options = runtimeClientFakeIPIPv6(t, toggle.options)
	if err = instance.prepareRuntimeFakeIP(context.Background(), toggle); err != nil {
		t.Fatal("store_fakeip IPv6 add did not select the family toggle", err)
	}
	publication := runtimeFakeIPPublication{}
	if publication.commit, err = toggle.fenceRuntimeFakeIP(); err != nil {
		t.Fatal(err)
	}
	if err = publication.abort(); !errors.Is(err, fakeip.ErrFamilyRestoreIncomplete) {
		t.Fatal("failed family restore was not reported to the runtime", err)
	}
	if err = publication.abort(); err != nil {
		t.Fatal("finished publication reported compensation twice", err)
	}
	toggle.abort()
	if inet4, inet6, _ := manager.RuntimeRangeIdentity(); inet4 != netip.MustParsePrefix("198.18.0.0/15") || inet6.IsValid() {
		t.Fatal("aborted toggle replaced the active allocator", inet4, inet6)
	}
}

// A fake-IP restore failure names its own owner; log, API and endpoint owners
// keep the generic entry only when they actually failed.
func TestRuntimeFakeIPRestoreFailureNamesFakeIPCompensation(t *testing.T) {
	box := &Box{runtime: &runtimeCoordinator{}}
	for _, other := range []bool{false, true} {
		g := &preparedRuntimeGraph{fakeIPCompensationError: fakeip.ErrFamilyRestoreIncomplete}
		if other {
			g.compensationError = errors.New("endpoint compensation")
		}
		record := &runtimePlanRecord{operation: &RuntimeConfigOperation{}}
		box.recordRuntimeCompensation(record, g)
		problems := record.operation.Errors
		if len(problems) != map[bool]int{false: 1, true: 2}[other] {
			t.Fatalf("compensation owners misreported: %+v", problems)
		}
		last := problems[len(problems)-1]
		if last.Code != "COMPENSATION_INCOMPLETE" || last.Path != "dns.servers" || !strings.Contains(last.Message, "fake-IP") {
			t.Fatalf("fake-IP restore failure not attributed: %+v", last)
		}
		if other && (problems[0].Code != "COMPENSATION_INCOMPLETE" || problems[0].Path != "") {
			t.Fatalf("generic compensation entry lost: %+v", problems[0])
		}
	}
}

// Plan admits a store_fakeip IPv6 toggle only when Apply's toggle accepts it:
// a cache that is not the manager's own instance is rejected at Plan.
func TestRuntimeFakeIPPersistentTogglePlanMatchesApply(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	physical := cachefile.New(context.Background(), logger, option.CacheFileOptions{Path: filepath.Join(t.TempDir(), "cache.db"), StoreFakeIP: true})
	scope := adapter.NewScope(context.Background(), logger)
	if err := physical.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	defer scope.Close()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.CacheFile](ctx, physical)
	manager := fakeip.NewEmptyManager(ctx, logger)
	if err := manager.Start(); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	persist := func(RuntimeIdentity, []byte) error { return nil }
	instance := &Box{runtime: &runtimeCoordinator{ctx: ctx, fakeIP: manager, persist: persist}}
	initial := runtimeFakeIPCandidate(t, "198.18.0.0/15")
	initial.initial = true
	if err := instance.prepareRuntimeFakeIP(context.Background(), initial); err != nil {
		t.Fatal(err)
	}
	if err := initial.fakeIPMigration.InitializePersistentStorage(ctx); err != nil {
		t.Fatal(err)
	}
	commit, err := initial.fenceRuntimeFakeIP()
	if err != nil {
		t.Fatal(err)
	}
	commit.Publish()
	initial.fakeIPMigration.ActivatePersistence()
	ipv6 := runtimeClientFakeIPIPv6(t, runtimeFakeIPCandidate(t, "198.18.0.0/15").options)
	if problems := instance.runtimeClientFakeIPRangeProblems(ipv6, 1); len(problems) != 0 {
		t.Fatal("toggle Apply accepts was rejected at Plan", problems)
	}
	foreignCtx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.CacheFile](foreignCtx, &runtimeUndoFailureCache{physical})
	foreign := &Box{runtime: &runtimeCoordinator{ctx: foreignCtx, fakeIP: manager, persist: persist}}
	problems := foreign.runtimeClientFakeIPRangeProblems(ipv6, 1)
	if len(problems) != 1 || problems[0].DependencyPath[0] != "fakeip.store_fakeip" {
		t.Fatal("Plan admitted a toggle Apply cannot carry", problems)
	}
	candidate := runtimeFakeIPCandidate(t, "198.18.0.0/15")
	candidate.options = ipv6
	if err := foreign.prepareRuntimeFakeIP(context.Background(), candidate); !errors.Is(err, fakeip.ErrPersistentMigrationRequired) {
		t.Fatal("Apply toggle preconditions diverged from Plan", err)
	}
}

// Registered as the Box's own cache view, so the persistent allocator binds
// to it. The commit lands; the Apply context is then canceled
// so publication aborts after the fence, and the restore fails.
type runtimeApplyUndoFailureCache struct {
	*cachefile.CacheFile
	cancel context.CancelFunc
}

func (c *runtimeApplyUndoFailureCache) FakeIPCommitFamilyChange(metadata *adapter.FakeIPMetadata, purgeIPv6 bool) (func() error, error) {
	if _, err := c.CacheFile.FakeIPCommitFamilyChange(metadata, purgeIPv6); err != nil {
		return nil, err
	}
	c.cancel()
	return func() error { return errors.New("injected undo failure") }, nil
}

// End to end through Apply: an aborted publication whose fake-IP restore fails
// settles as ABORTED_DEGRADED with the fake-IP compensation code.
func TestRuntimeFakeIPApplyFailedFamilyRestoreSettlesDegraded(t *testing.T) {
	f, options := runtimeFakeIPCleanupConstruction(t, filepath.Join(t.TempDir(), "cache.db"), nil)
	// DNS stores need the concrete cache type; this test only exercises fake-IP.
	options.Experimental.CacheFile.StoreDNS = false
	applyCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	view := runtimeCacheFileView
	t.Cleanup(func() { runtimeCacheFileView = view })
	runtimeCacheFileView = func(cache *cachefile.CacheFile) adapter.CacheFile {
		return &runtimeApplyUndoFailureCache{CacheFile: cache, cancel: cancel}
	}
	instance, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	f.box = instance
	t.Cleanup(func() { _ = instance.CloseWithResult() })
	if err := f.box.BindRuntimePersistenceOptions(func(RuntimeIdentity, []byte) error { return nil }, "exact_configuration_file", true); err != nil {
		t.Fatal(err)
	}
	f.start(t)
	before := f.identity()
	ipv6 := runtimeClientFakeIPIPv6(t, options.Options)
	encoded, err := json.MarshalContext(f.ctx, ipv6)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.box.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", before, encoded, nil, RuntimeClientImpactPolicyExplicit)
	if err != nil || !plan.Applicable {
		t.Fatal("store_fakeip IPv6 toggle was not planned as hot reload", plan, err)
	}
	op, err := f.box.applyRuntimeConfig(applyCtx, "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
	if err != nil || op.Active != before || strings.HasPrefix(op.State, "COMMITTED") {
		t.Fatalf("aborted toggle changed the active graph: %+v %v", op, err)
	}
	var state string
	var reported []RuntimePlanError
	waitRetryState(t, f.box.runtime, func() bool {
		record := f.box.runtime.plans[plan.TransactionID]
		if record == nil || record.operation == nil || record.inFlight || !strings.HasPrefix(record.operation.State, "ABORTED_") {
			return false
		}
		state, reported = record.operation.State, append([]RuntimePlanError(nil), record.operation.Errors...)
		return true
	})
	attributed := false
	for _, problem := range reported {
		attributed = attributed || problem.Code == "COMPENSATION_INCOMPLETE" && problem.Path == "dns.servers"
	}
	if state != "ABORTED_DEGRADED" || !attributed {
		t.Fatalf("failed fake-IP restore settled as %q %+v", state, reported)
	}
}

package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func TestRuntimePlanPreconditionsRejectBeforeAnyConstruction(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	_, valid := f.plan(t, runtimeTestConfig(1081, "example.org"))
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := os.WriteFile(path, runtimeTestSourceBytes("example.org"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, competing := f.plan(t, runtimeTestLocalConfig(path))
	_, unchanged := f.plan(t, runtimeTestConfig(1080, "example.org"))
	for name, mutate := range map[string]func(*RuntimeConfigApply){
		"contract":         func(v *RuntimeConfigApply) { v.ContractVersion++ },
		"incarnation":      func(v *RuntimeConfigApply) { v.Expected.Incarnation = "foreign" },
		"revision":         func(v *RuntimeConfigApply) { v.Expected.Revision++ },
		"effective digest": func(v *RuntimeConfigApply) { v.Expected.EffectiveDigest = "changed" },
		"control revision": func(v *RuntimeConfigApply) { v.Expected.ControlRevision++ },
		"candidate digest": func(v *RuntimeConfigApply) { v.CandidateDigest = "changed" },
		"accepted impacts": func(v *RuntimeConfigApply) { v.AcceptedImpactDigest = "changed" },
		"plan":             func(v *RuntimeConfigApply) { v.PlanID = "other" },
		"transaction":      func(v *RuntimeConfigApply) { v.TransactionID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			mutate(&request)
			if _, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", request); err == nil {
				t.Fatal("invalid bound plan accepted")
			}
			if f.count("a") != 1 || f.identity() != valid.Expected {
				t.Fatal("rejected request performed preparation or publication")
			}
		})
	}
	if _, err := f.box.applyRuntimeConfig(context.Background(), "actor-b", valid); err == nil {
		t.Fatal("plan actor binding ignored")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, request := range []RuntimeConfigApply{valid, unchanged} {
		if _, err := f.box.applyRuntimeConfig(canceled, "actor-a", request); !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-admission cancellation = %v", err)
		}
		f.box.runtime.access.Lock()
		consumed := f.box.runtime.plans[request.TransactionID].consumed
		f.box.runtime.access.Unlock()
		if consumed {
			t.Fatal("rejected requests consumed the still-valid one-to-one plan")
		}
	}
	operation, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", valid)
	if err != nil || operation.Active.Revision != 2 {
		t.Fatalf("valid original request no longer executable: %+v %v", operation, err)
	}
	for _, competing := range []RuntimeConfigApply{competing, unchanged} {
		rejected, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", competing)
		if err != nil || rejected.State != "REJECTED_UNAPPLIED" || rejected.Before != competing.Expected ||
			rejected.Active != competing.Expected || len(rejected.Errors) != 1 || rejected.Errors[0].Code != "PLAN_PRECONDITION_CHANGED" {
			t.Fatalf("stale Apply did not return an unapplied receipt: %+v %v", rejected, err)
		}
		f.box.runtime.access.Lock()
		record := f.box.runtime.plans[competing.TransactionID]
		retained := record.options.Outbounds != nil || record.sources != nil
		f.box.runtime.access.Unlock()
		if retained {
			t.Fatal("rejected receipt retained Apply-only options or sources")
		}
		status, err := f.box.GetRuntimeConfigStatus("actor-a", competing.Expected.Incarnation, competing.TransactionID)
		if err != nil || status.Active != operation.Active || status.LookupState != "FOUND" || status.Operation == nil ||
			status.Operation.State != rejected.State || status.Operation.TransactionID != competing.TransactionID {
			t.Fatalf("stale Apply receipt could not be reconciled: %+v %v", status, err)
		}
		competing.CandidateDigest = "changed"
		if _, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", competing); err == nil {
			t.Fatal("consumed rejection ticket accepted a different request")
		}
	}
	if f.identity() != operation.Active {
		t.Fatal("the rejected ticket changed the published identity")
	}
}

func TestRuntimePlansAreBoundedExpiringDetachedAndNeverReuseIdentifiers(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	now := time.Unix(1700000000, 0)
	f.box.runtime.access.Lock()
	f.box.runtime.now = func() time.Time { return now }
	f.box.runtime.access.Unlock()
	first, firstRequest := f.plan(t, runtimeTestConfig(1081, "example.org"))
	if first.ExpiresAtUnixMilli != now.Add(runtimePlanLifetime).UnixMilli() || first.PlanID == first.TransactionID {
		t.Fatal("plan lifetime or one-to-one identifiers were not minted")
	}
	identities := map[string]bool{first.PlanID: true, first.TransactionID: true}
	for i := 1; i < runtimePlanLimit; i++ {
		plan, _ := f.plan(t, runtimeTestConfig(1081, "example.org"))
		if identities[plan.PlanID] || identities[plan.TransactionID] {
			t.Fatal("live plan identifier reused")
		}
		identities[plan.PlanID] = true
		identities[plan.TransactionID] = true
	}
	if _, err := f.box.planRuntimeConfig(context.Background(), "actor-a", f.identity(), runtimeTestConfig(1081, "example.org")); err == nil {
		t.Fatal("unbounded plan admission")
	}
	if f.count("a") != 1 || f.count("b") != 1 {
		t.Fatal("planning constructed runtime components")
	}
	f.box.runtime.access.Lock()
	now = now.Add(runtimePlanLifetime)
	f.box.runtime.access.Unlock()
	if _, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", firstRequest); err == nil {
		t.Fatal("plan accepted at its exclusive expiry boundary")
	}
	next, _ := f.plan(t, runtimeTestConfig(1081, "example.org"))
	if identities[next.PlanID] || identities[next.TransactionID] {
		t.Fatal("expired plan identity reused")
	}
	f.box.runtime.access.Lock()
	count := len(f.box.runtime.plans)
	charge := f.box.runtime.planStorage
	recordCharge := f.box.runtime.plans[next.TransactionID].storageCharge
	f.box.runtime.access.Unlock()
	if count != 1 || charge != recordCharge || charge <= 0 {
		t.Fatalf("expired plans not released from bounded accounting: count %d charge %d record %d", count, charge, recordCharge)
	}
	if _, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", firstRequest); err == nil {
		t.Fatal("pruned transaction became executable again")
	}
}

func TestRuntimeConsumedPlanReleasesSourceStorageBeforeReceiptExpiry(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	path := filepath.Join(t.TempDir(), "sites.json")
	content := append(runtimeTestSourceBytes("example.org"), strings.Repeat(" ", 4096)...)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	_, request := f.plan(t, runtimeTestLocalConfig(path))
	c := f.box.runtime
	c.access.Lock()
	record := c.plans[request.TransactionID]
	originalCharge := record.storageCharge
	otherCharge := runtimePlanStorageLimit - c.planStorage
	c.plans["held-budget"] = &runtimePlanRecord{storageCharge: otherCharge}
	c.planStorage += otherCharge
	c.access.Unlock()

	operation, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request)
	if err != nil || operation.Active == request.Expected {
		t.Fatalf("source plan did not publish: %+v %v", operation, err)
	}
	replayed, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request)
	if err != nil || replayed.Active != operation.Active {
		t.Fatalf("consumed receipt lost exact replay: %+v %v", replayed, err)
	}
	c.access.Lock()
	gotCharge, total, detached := record.storageCharge, c.planStorage, record.sources == nil
	c.access.Unlock()
	if want := originalCharge - 2*len(content); !detached || gotCharge != want || total != otherCharge+want {
		t.Fatalf("retained source storage after Apply: record=%d want=%d, total=%d detached=%t", gotCharge, want, total, detached)
	}
	plan, err := f.box.PlanRuntimeConfig(t.Context(), "actor-a", operation.Active, runtimeTestConfig(1081, "example.org"))
	if err != nil || !plan.Applicable {
		t.Fatalf("released source storage did not admit a new plan: %+v %v", plan.Errors, err)
	}
}

func TestRuntimePreparationPanicReleasesApplyInputs(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	path := filepath.Join(t.TempDir(), "sites.json")
	r3SourceWrite(t, path, runtimeTestSourceBytes("example.org"))
	f.setConstructorHook(func(*runtimeTestSocks) error { panic("injected constructor panic") })
	candidate := strings.Replace(string(runtimeTestLocalConfig(path)), `"server_port":1080`, `"server_port":1081`, 1)
	_, req := f.plan(t, []byte(candidate))
	op, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", req)
	if err != nil || op.Active != req.Expected || len(op.Errors) == 0 || op.Errors[0].Code != "PREPARATION_PANIC" {
		t.Fatalf("panic changed the active graph or lost its receipt: %+v / %v", op, err)
	}
	c := f.box.runtime
	c.access.Lock()
	defer c.access.Unlock()
	record := c.plans[req.TransactionID]
	if record.sources != nil || record.options.Outbounds != nil {
		t.Fatal("panicking candidate retained Apply inputs")
	}
}

func TestRuntimePlanInputAndSequenceBudgetsDoNotChangeActiveGraph(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	before := f.identity()
	for _, input := range [][]byte{nil, make([]byte, runtimeConfigByteLimit+1)} {
		if _, err := f.box.planRuntimeConfig(context.Background(), "actor-a", before, input); err == nil {
			t.Fatal("input budget accepted")
		}
	}
	invalid, err := f.box.planRuntimeConfig(context.Background(), "actor-a", before, []byte(`{"outbounds":[{"type":"unknown","password":"must-not-appear"}]}`))
	if err != nil || invalid.Applicable || len(invalid.Errors) != 1 || invalid.Errors[0].Code != "INVALID_CONFIG" || invalid.Errors[0].Message != "configuration failed schema validation" {
		t.Fatalf("invalid config was not safely diagnosed: %+v %v", invalid, err)
	}
	f.box.runtime.access.Lock()
	f.box.runtime.sequence = math.MaxUint64
	f.box.runtime.access.Unlock()
	if _, err := f.box.planRuntimeConfig(context.Background(), "actor-a", before, runtimeTestConfig(1081, "example.org")); err == nil {
		t.Fatal("transaction sequence wrapped")
	}
	if f.identity() != before || f.count("a") != 1 {
		t.Fatal("planning failure changed active resources")
	}
}

func TestRuntimePublicCapabilityRequiresStartedGraphAndPreservesReplay(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	initial := f.box.RuntimeCapabilities()
	if initial.Enabled || initial.Identity.Incarnation == "" || initial.ImplementationManifestDigest == "" {
		t.Fatal("pre-start identity/manifest must exist without admitting mutations")
	}
	if _, err := f.box.PlanRuntimeConfig(context.Background(), "actor-a", f.identity(), runtimeTestConfig(1081, "example.org")); err == nil {
		t.Fatal("public Plan admitted an unstarted graph")
	}
	f.start(t)
	before := f.identity()
	capability := f.box.RuntimeCapabilities()
	if !capability.Enabled || capability.FullConfiguration || capability.ImplementationManifestDigest != initial.ImplementationManifestDigest {
		t.Fatal("started daily capability or stable implementation manifest is incorrect")
	}
	path := filepath.Join(t.TempDir(), "sites.json")
	if err := os.WriteFile(path, runtimeTestSourceBytes("example.org"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := f.box.PlanRuntimeConfig(context.Background(), "actor-a", before, runtimeTestLocalConfig(path))
	if err != nil || !plan.Applicable {
		t.Fatalf("public Plan: %+v %v", plan, err)
	}
	request := RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest}
	// Model the real startup window after graph publication but before all
	// stable API/listener Started callbacks have finished.
	f.box.runtime.access.Lock()
	f.box.runtime.initialPhase = 1
	f.box.runtime.access.Unlock()
	if f.box.RuntimeCapabilities().Enabled {
		t.Fatal("partially started graph advertised ready")
	}
	if _, err := f.box.PlanRuntimeConfig(context.Background(), "actor-a", before, runtimeTestConfig(1081, "example.org")); err == nil {
		t.Fatal("published-but-unready graph admitted Plan")
	}
	if _, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request); err == nil {
		t.Fatal("published-but-unready graph admitted Apply")
	}
	f.box.runtime.access.Lock()
	f.box.runtime.initialPhase = 2
	f.box.runtime.access.Unlock()
	operation, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || operation.Active.Revision != before.Revision+1 || operation.State != "COMMITTED_DURABILITY_PENDING" || operation.Durable {
		t.Fatalf("public Apply without owner must truthfully retain durability debt: %+v %v", operation, err)
	}
	if _, err := f.box.PlanRuntimeConfig(context.Background(), "actor-a", before, runtimeTestConfig(1082, "example.org")); err == nil {
		t.Fatal("stale public Plan admitted")
	}
	count := f.count("a")
	f.box.runtime.access.Lock()
	f.box.runtime.preparing = true
	f.box.runtime.access.Unlock()
	replay, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	f.box.runtime.access.Lock()
	f.box.runtime.preparing = false
	f.box.runtime.access.Unlock()
	if err != nil || replay.Active != operation.Active || f.count("a") != count {
		t.Fatal("public replay reconstructed the graph")
	}
	f.box.runtime.access.Lock()
	record := f.box.runtime.plans[request.TransactionID]
	retained := record.options.Outbounds != nil || record.sources != nil || record.canonical == nil
	f.box.runtime.access.Unlock()
	if retained {
		t.Fatal("consumed receipt retained Apply-only options or sources")
	}
	if _, err := f.box.ApplyRuntimeConfig(context.Background(), "another-owner", request); err == nil {
		t.Fatal("foreign actor acquired a receipt")
	}
}

func TestRuntimeCapacityDiagnosticCountsOnlyUnconfirmedRetirements(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	c := f.box.runtime
	barrier := newRuntimeTestBarrier()
	t.Cleanup(barrier.open)
	closeFailure := errors.New("fixture cleanup failure")
	closeCallbacks := []func() error{
		func() error { barrier.block(); return nil },
		func() error { return closeFailure },
		nil,
	}
	var retained []*runtimegraph.ResourceOwner
	c.access.Lock()
	for seq := uint64(1); len(c.catalog) < runtimeResourceLimit; seq++ {
		id := adapter.RuntimeResourceID{Incarnation: "capacity-diagnostic", Sequence: seq}
		var closeFn func() error
		if seq <= uint64(len(closeCallbacks)) {
			closeFn = closeCallbacks[seq-1]
		}
		owner, err := runtimegraph.NewResourceOwner(t.Context(), id, nil, closeFn)
		if err != nil {
			c.access.Unlock()
			t.Fatal(err)
		}
		c.catalog[id] = &runtimeResource{id: id, owner: owner}
		if seq <= uint64(len(closeCallbacks)) {
			retained = append(retained, owner)
		}
	}
	// Failed and rejected receipts carry no retirement state; only unconfirmed
	// retirements of published generations are charged as retiring.
	for index, state := range []RuntimeConfigOperation{
		{State: "ABORTED_UNAPPLIED"},
		{State: "REJECTED_UNAPPLIED"},
		{RetirementState: "DRAINED"},
		{RetirementState: "PENDING"},
		{RetirementState: "DRAINING"},
		{RetirementState: "UNKNOWN"},
	} {
		c.plans[fmt.Sprint("capacity-diagnostic-", index)] = &runtimePlanRecord{operation: &state}
	}
	unreferenced := len(c.catalog) - len(c.resources) - len(retained)
	c.access.Unlock()
	closing, failed, held := retained[0], retained[1], retained[2]
	t.Cleanup(func() {
		c.access.Lock()
		delete(c.catalog, failed.ID())
		c.access.Unlock()
	})
	lease, err := held.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.Release)
	held.Seal()
	closing.Seal()
	runtimeTestWait(t, barrier.entered, "retiring owner close")
	failed.Seal()
	if err := failed.WaitClosed(runtimeTestContext(t)); !errors.Is(err, closeFailure) {
		t.Fatal(err)
	}
	var options option.Options
	if err := json.UnmarshalContext(f.ctx, runtimeTestConfig(1081, "example.org"), &options); err != nil {
		t.Fatal(err)
	}
	identity := f.identity()
	identity.Revision++
	prepared, err := f.box.constructRuntimeGraph(context.Background(), identity, options)
	if prepared != nil {
		prepared.abort()
	}
	want := fmt.Sprintf(" retiring=3 retained_referenced=1 retained_closing=1 retained_closed=0 retained_quarantined=1 retained_unreadable=0 retained_unreferenced=%d", unreferenced)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("unexpected capacity diagnostic: %v", err)
	}

	// Order the next preparation's initial prune before the close completes.
	next := &preparedRuntimeGraph{}
	c.access.Lock()
	c.pruneRuntimeCatalogLocked()
	fullBeforeClose := len(c.catalog) == runtimeResourceLimit
	c.access.Unlock()
	if !fullBeforeClose {
		t.Fatal("initial prune removed an owner that was still closing")
	}
	barrier.open()
	if err := closing.WaitClosed(runtimeTestContext(t)); err != nil {
		t.Fatal(err)
	}

	c.access.Lock()
	defer c.access.Unlock()
	if !c.runtimeCatalogFullLocked(prepared) || !strings.Contains(c.runtimeCatalogPressureLocked(prepared), "retained_closed=1") {
		t.Fatal("a second allocation attempt in the same preparation rescanned the catalog")
	}
	if c.runtimeCatalogFullLocked(next) || len(c.catalog) != runtimeResourceLimit-1 {
		t.Fatal("capacity check did not reclaim the successfully closed owner")
	}
	if c.catalog[closing.ID()] != nil || c.catalog[held.ID()] == nil || c.catalog[failed.ID()] == nil {
		t.Fatal("capacity recheck did not respect owner completion")
	}
}

// runtimePlanAdvancingContext advances the active identity on the first
// cancellation check, which Plan performs only after its admission check.
type runtimePlanAdvancingContext struct {
	context.Context
	advance func()
}

func (c *runtimePlanAdvancingContext) Err() error {
	if c.advance != nil {
		c.advance()
		c.advance = nil
	}
	return c.Context.Err()
}

func TestRuntimePlanReportsStaleRuntimeWhenActiveAdvancesBeforeRootCapture(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	coordinator := f.box.runtime
	ctx := &runtimePlanAdvancingContext{
		Context: t.Context(),
		advance: func() {
			coordinator.access.Lock()
			coordinator.active.ControlRevision++
			coordinator.access.Unlock()
		},
	}
	plan, err := f.box.planRuntimeConfig(ctx, "actor-a", f.identity(), runtimeTestConfig(1081, "example.org"))
	if err == nil || err.Error() != "stale or stopped runtime" || len(plan.Errors) != 0 {
		t.Fatalf("active change before root capture became a plan error: errors=%+v, err=%v", plan.Errors, err)
	}
}

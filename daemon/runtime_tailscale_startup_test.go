//go:build with_tailscale

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/protocol/group"
	protocolTS "github.com/sagernet/sing-box/protocol/tailscale"
	"github.com/sagernet/sing/service"
)

func TestRuntimeTailscaleNativeAdditionKeepsOriginalPhysicalChildInDNSCohort(t *testing.T) {
	host, raw, originalState := runtimeTailscaleStartupFixture(t)
	platform := &nativeTailscaleClaimsFixture{owners: make(map[string]adapter.RuntimeTailscaleWriterScope)}
	host.ctx = service.ContextWith[adapter.PlatformInterface](host.ctx, platform)
	transport.RegisterUDP(service.FromContext[adapter.DNSTransportRegistry](host.ctx).(*dns.TransportRegistry))
	group.RegisterSelector(service.FromContext[adapter.OutboundRegistry](host.ctx).(*outbound.Registry))
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	remote := map[string]any{
		"type": "udp", "tag": "remote", "server": "127.0.0.1", "detour": "choose",
	}
	config["dns"] = map[string]any{"servers": []map[string]any{remote}}
	logOptions := config["log"].(map[string]any)
	logOptions["level"] = "info"
	selector := map[string]any{"type": "selector", "tag": "choose", "outbounds": []string{"direct", "retained"}, "default": "direct"}
	config["outbounds"] = []map[string]any{{"type": "direct", "tag": "direct"}, selector}
	config["route"] = map[string]any{"final": "choose"}
	encode := func() string {
		t.Helper()
		content, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	start := startWithTailscaleCohort(t, host, encode())
	if len(start.InitialChildren) != 1 || len(start.InitialChildren[0].Nodes) != 1 ||
		start.InitialChildren[0].Nodes[0].StateDirectory != originalState {
		t.Fatal("initial cohort did not capture the original Tailscale writer")
	}
	original := start.InitialChildren[0]
	ctx := ContextWithRuntimeActor(context.Background(), "owner")
	active, err := host.GetRuntimeCapabilities(ctx, nil)
	if err != nil || !slices.Contains(active.TailscaleHotFeatures, "ts-android-multi-add-v1") {
		t.Fatalf("running Core did not advertise Android multi-add: %v %v", active, err)
	}
	planConfig := func() *RuntimeConfigPlan {
		t.Helper()
		plan, err := host.PlanRuntimeConfig(ctx, &PlanRuntimeConfigRequest{
			ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
			ConfigContent: encode(), ClientImpactPolicyVersion: uint32(box.RuntimeClientImpactPolicyExplicit),
		})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	apply := func(plan *RuntimeConfigPlan) {
		t.Helper()
		if !plan.Applicable {
			t.Fatalf("original writers could not be retained: %v", plan.Errors)
		}
		operation, err := host.ApplyRuntimeConfig(ctx, &ApplyRuntimeConfigRequest{
			ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
			PlanId: plan.PlanId, TransactionId: plan.TransactionId, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
		})
		if err != nil {
			t.Fatal(err)
		}
		if (operation.State != RuntimeOperationState_COMMITTED && operation.State != RuntimeOperationState_COMMITTED_DURABILITY_PENDING) ||
			operation.Active.Incarnation != active.Active.Incarnation || operation.Active.AppliedRevision != active.Active.AppliedRevision+1 {
			t.Fatalf("Apply did not publish the next graph of the original instance: %v %v", operation.State, operation.Errors)
		}
		active.Active, active.ControlRevision = operation.Active, operation.ControlRevision
	}
	retained := func() (logical, physical *protocolTS.Endpoint) {
		t.Helper()
		lease, _, connected, err := host.instance.instance.AcquireRuntimeAPI()
		if err != nil || !connected {
			t.Fatalf("active graph unavailable: %v", err)
		}
		defer lease.Release()
		value, _ := lease.View().EndpointManager().Get("retained")
		logical, ok := value.(*protocolTS.Endpoint)
		if !ok {
			t.Fatal("active graph lost the original Tailscale binding")
		}
		physical, _ = logical.NATIdentity().(*protocolTS.Endpoint)
		if physical == nil {
			t.Fatal("active graph lost the original Tailscale owner")
		}
		return logical, physical
	}
	_, physical := retained()
	logOptions["level"] = "debug"
	apply(planConfig())
	beforeDNS, afterLog := retained()
	remote["server_port"] = 5353 // Force a logical rebuild with zero new Tailscale writers.
	apply(planConfig())
	afterDNS, afterDNSPhysical := retained()
	if afterDNS == beforeDNS || afterLog != physical || afterDNSPhysical != physical {
		t.Fatal("logical DNS cohort replacement did not reuse the original physical child")
	}

	children := config["endpoints"].([]any)
	old := children[0].(map[string]any)
	addedState := filepath.Join(filepath.Dir(originalState), "new-state")
	added := map[string]any{
		"type": "tailscale", "tag": "new-child", "state_directory": addedState,
		"taildrop_directory": filepath.Join(filepath.Dir(originalState), "new-drop"),
		"hostname":           "new-node", "control_url": "http://127.0.0.1:1", "on_demand": true,
	}
	config["endpoints"] = append(children, added)
	selector["outbounds"] = []string{"direct", "retained", "new-child"}
	expectRestart := func(path string) {
		t.Helper()
		plan := planConfig()
		if plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "RESTART_REQUIRED" || plan.Errors[0].EffectivePath != path {
			t.Fatalf("expected %s to require restart: %v", path, plan.Errors)
		}
	}
	old["auth_key"] = "changed-fixture-auth"
	expectRestart("endpoints.retained")
	delete(old, "auth_key")
	config["endpoints"] = []any{added}
	selector["outbounds"] = []string{"direct", "new-child"}
	expectRestart("endpoints.retained")
	old["tag"] = "renamed"
	config["endpoints"] = append(children, added)
	selector["outbounds"] = []string{"direct", "renamed", "new-child"}
	expectRestart("endpoints.retained")
	old["tag"] = "retained"
	selector["outbounds"] = []string{"direct", "retained", "new-child"}

	added["state_directory"] = originalState
	overlap := planConfig()
	if overlap.Applicable || len(overlap.Errors) != 1 || overlap.Errors[0].Code != "RESTART_REQUIRED" {
		t.Fatalf("an overlapping new writer was admitted: %v", overlap.Errors)
	}
	added["state_directory"] = addedState
	extraState := filepath.Join(filepath.Dir(originalState), "extra-state")
	extra := map[string]any{
		"type": "tailscale", "tag": "extra", "state_directory": extraState,
		"taildrop_directory": filepath.Join(filepath.Dir(originalState), "extra-drop"),
		"hostname":           "extra-node", "control_url": "http://127.0.0.1:1", "on_demand": true, "system_interface": true,
	}
	config["endpoints"] = append(children, added, extra)
	expectRestart("endpoints.extra")
	delete(extra, "system_interface")

	plan := planConfig()
	platform.mu.Lock()
	unclaimed := len(platform.owners) == 0 && len(platform.releases) == 0
	platform.mu.Unlock()
	if len(host.snapshotTailscaleRetirementRuns()) != 2 || !unclaimed {
		t.Fatal("zero-writer Apply or advisory Plan changed the original native census")
	}
	apply(plan)
	runs := host.snapshotTailscaleRetirementRuns()
	platform.mu.Lock()
	scope, hasWriter := platform.owners[addedState]
	extraScope, hasExtra := platform.owners[extraState]
	writerCount := len(platform.owners)
	platform.mu.Unlock()
	_, afterAddition := retained()
	if len(runs) != 4 || !hasWriter || !hasExtra || writerCount != 2 ||
		scope.Binding.ConfigDigest != plan.CandidateDigest || extraScope.Binding.ConfigDigest != plan.CandidateDigest ||
		afterAddition != physical ||
		runs[1].snapshot().RunNonce != original.RunNonce || runs[1].snapshot().Terminal != "Unknown" ||
		scope.ResourceID == extraScope.ResourceID || scope.Binding.RunNonce == extraScope.Binding.RunNonce ||
		!slices.ContainsFunc(runs[2:], func(run *tailscaleRetirementRun) bool { return run.binding == scope.Binding }) ||
		!slices.ContainsFunc(runs[2:], func(run *tailscaleRetirementRun) bool { return run.binding == extraScope.Binding }) {
		t.Fatal("Apply recreated the original physical child or failed to admit both exact new writers")
	}
	if err := host.CloseService(); err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if row := run.snapshot(); !row.CensusComplete || row.Terminal == "Unknown" {
			t.Fatal("Close left an original writer unconfirmed")
		}
	}
	platform.mu.Lock()
	defer platform.mu.Unlock()
	if len(platform.owners) != 0 || !reflect.DeepEqual(platform.releases, []bool{true, true}) {
		t.Fatal("Close did not release each exact warm writer once")
	}
}

type nativeTailscaleStartupFixture struct {
	*nativeTailscaleClaimsFixture
	retire func(string, adapter.RuntimeTailscaleDirectories) error
}

func (*nativeTailscaleStartupFixture) SupportsOriginalTailscaleRetirement() bool { return true }

func (p *nativeTailscaleStartupFixture) RetireOriginalTailscaleWriter(tag string, directories adapter.RuntimeTailscaleDirectories) error {
	return p.retire(tag, directories)
}

func TestRuntimeTailscaleStartupWriterHotRetirement(t *testing.T) {
	host, raw, originalState := runtimeTailscaleStartupFixture(t)
	base := &nativeTailscaleClaimsFixture{owners: make(map[string]adapter.RuntimeTailscaleWriterScope)}
	platform := &nativeTailscaleStartupFixture{nativeTailscaleClaimsFixture: base}
	host.ctx = service.ContextWith[adapter.PlatformInterface](host.ctx, platform)
	start := startWithTailscaleCohort(t, host, raw)
	run := host.snapshotTailscaleRetirementRuns()[1]
	requested := make(chan adapter.RuntimeTailscaleDirectories, 1)
	allowReturn := make(chan struct{})
	var unblock sync.Once
	defer unblock.Do(func() { close(allowReturn) })
	platform.retire = func(tag string, directories adapter.RuntimeTailscaleDirectories) error {
		row := run.snapshot()
		select {
		case <-run.closeFinished:
		default:
			return errors.New("startup callback preceded the original physical close")
		}
		if tag != "retained" || row.RunNonce != start.InitialChildren[0].RunNonce || !row.CensusComplete ||
			row.Terminal != "SealedDrained" {
			return errors.New("startup callback did not follow the original writer proof")
		}
		requested <- directories
		<-allowReturn
		return nil
	}
	ctx := ContextWithRuntimeActor(context.Background(), "owner")
	active, err := host.GetRuntimeCapabilities(ctx, nil)
	if err != nil || !slices.Contains(active.TailscaleHotFeatures, "ts-android-delete-startup-v1") {
		t.Fatalf("registered startup owner did not expose its capability: %v %v", active, err)
	}
	apply := func(content string) *RuntimeConfigOperation {
		t.Helper()
		plan, err := host.PlanRuntimeConfig(ctx, &PlanRuntimeConfigRequest{
			ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
			ConfigContent: content, ClientImpactPolicyVersion: uint32(box.RuntimeClientImpactPolicyExplicit),
		})
		if err != nil || !plan.Applicable {
			t.Fatalf("startup writer change was not applicable: %v %v", plan, err)
		}
		operation, err := host.ApplyRuntimeConfig(ctx, &ApplyRuntimeConfigRequest{
			ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
			PlanId: plan.PlanId, TransactionId: plan.TransactionId, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
		})
		if err != nil || operation.Active.Incarnation != active.Active.Incarnation ||
			operation.Active.AppliedRevision != active.Active.AppliedRevision+1 {
			t.Fatalf("startup writer change did not commit in its original incarnation: %v %v", operation, err)
		}
		active.Active, active.ControlRevision = operation.Active, operation.ControlRevision
		return operation
	}
	removal := apply(`{"log":{"disabled":true}}`)
	select {
	case directories := <-requested:
		if directories.State != originalState || directories.Taildrop != filepath.Join(filepath.Dir(originalState), "drop") {
			t.Fatal("callback lost the original startup directories", directories)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup writer did not send its original retirement callback")
	}
	status := func() string {
		t.Helper()
		value, err := host.GetRuntimeConfigStatus(ctx, &RuntimeConfigStatusRequest{
			ContractVersion: box.RuntimeConfigContractVersion, RuntimeIncarnation: active.Active.Incarnation, TransactionId: removal.TransactionId,
		})
		if err != nil || value.Operation == nil {
			t.Fatalf("startup writer retirement receipt unavailable: %v %v", value, err)
		}
		return value.Operation.RetirementState
	}
	if got := status(); got != "PENDING" {
		t.Fatal("drain was certified before the startup owner response", got)
	}
	unblock.Do(func() { close(allowReturn) })
	deadline := time.Now().Add(5 * time.Second)
	for status() != "DRAINED" {
		if time.Now().After(deadline) {
			t.Fatal("startup writer did not drain", status())
		}
		time.Sleep(time.Millisecond)
	}
	apply(raw)
	if err := host.CloseService(); err != nil {
		t.Fatal(err)
	}
	base.mu.Lock()
	defer base.mu.Unlock()
	if len(requested) != 0 || len(base.owners) != 0 || !reflect.DeepEqual(base.releases, []bool{true}) {
		t.Fatal("re-added runtime writer did not use its own claim and release")
	}
}

// A desktop-shaped (non-native) hot addition: its census row carries the
// accepted Plan digest rather than a digest of the construction bytes, and the
// running Core advertises that behavior by name.
func TestRuntimeTailscaleHotAdditionRowCarriesPlanDigest(t *testing.T) {
	host, raw, originalState := runtimeTailscaleStartupFixture(t)
	startWithTailscaleCohort(t, host, raw)
	ctx := ContextWithRuntimeActor(context.Background(), "owner")
	active, err := host.GetRuntimeCapabilities(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(active.TailscaleHotFeatures, "ts-plan-digest-all-v1") {
		t.Fatalf("running Core does not advertise its Plan-digest census rows: %v", active.TailscaleHotFeatures)
	}
	var config map[string]any
	if err = json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	config["endpoints"] = append(config["endpoints"].([]any), map[string]any{
		"type": "tailscale", "tag": "new-child", "state_directory": filepath.Join(filepath.Dir(originalState), "new-state"),
		"taildrop_directory": filepath.Join(filepath.Dir(originalState), "new-drop"),
		"hostname":           "new-node", "control_url": "http://127.0.0.1:1", "on_demand": true,
	})
	content, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := host.PlanRuntimeConfig(ctx, &PlanRuntimeConfigRequest{
		ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
		ConfigContent: string(content), ClientImpactPolicyVersion: uint32(box.RuntimeClientImpactPolicyExplicit),
	})
	if err != nil || !plan.Applicable {
		t.Fatalf("desktop hot addition was not applicable: %v %v", plan.GetErrors(), err)
	}
	operation, err := host.ApplyRuntimeConfig(ctx, &ApplyRuntimeConfigRequest{
		ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
		PlanId: plan.PlanId, TransactionId: plan.TransactionId, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
	})
	if err != nil || operation.State != RuntimeOperationState_COMMITTED && operation.State != RuntimeOperationState_COMMITTED_DURABILITY_PENDING {
		t.Fatalf("desktop hot addition did not commit: %v %v", operation.GetErrors(), err)
	}
	runs := host.snapshotTailscaleRetirementRuns()
	if len(runs) != 3 {
		t.Fatalf("hot addition did not append exactly one census row: %d", len(runs))
	}
	if added, startup := runs[2].snapshot(), runs[1].snapshot(); added.ConfigDigest != plan.CandidateDigest || startup.ConfigDigest == plan.CandidateDigest {
		t.Fatalf("census rows do not distinguish the Plan-born child: startup %s, added %s, plan %s", startup.ConfigDigest, added.ConfigDigest, plan.CandidateDigest)
	}
	if err = host.CloseService(); err != nil {
		t.Fatal(err)
	}
}

// Android hot addition that fails after the native claim: the original
// physical close returns the claim to the host before the receipt settles
// ABORTED_UNAPPLIED, so the App never withdraws a still-claimed directory.
func TestRuntimeTailscaleNativeAdditionAbortReturnsClaimBeforeReceipt(t *testing.T) {
	t.Run("cancel before directory entry", func(t *testing.T) {
		checkRuntimeTailscaleNativeAdditionAbort(t, false)
	})
	t.Run("second claim refused", func(t *testing.T) {
		checkRuntimeTailscaleNativeAdditionAbort(t, true)
	})
}

func checkRuntimeTailscaleNativeAdditionAbort(t *testing.T, rejectSecond bool) {
	t.Helper()
	host, raw, originalState := runtimeTailscaleStartupFixture(t)
	platform := &nativeTailscaleClaimsFixture{owners: make(map[string]adapter.RuntimeTailscaleWriterScope)}
	host.ctx = service.ContextWith[adapter.PlatformInterface](host.ctx, platform)
	startWithTailscaleCohort(t, host, raw)
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(originalState)
	config["endpoints"] = append(config["endpoints"].([]any), map[string]any{
		"type": "tailscale", "tag": "added", "state_directory": filepath.Join(root, "added-state"),
		"taildrop_directory": filepath.Join(root, "added-drop"), "hostname": "added", "control_url": "http://127.0.0.1:1", "on_demand": true,
	})
	if rejectSecond {
		config["endpoints"] = append(config["endpoints"].([]any), map[string]any{
			"type": "tailscale", "tag": "second", "state_directory": filepath.Join(root, "second-state"),
			"taildrop_directory": filepath.Join(root, "second-drop"), "hostname": "second", "control_url": "http://127.0.0.1:1", "on_demand": true,
		})
	}
	content, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := ContextWithRuntimeActor(context.Background(), "owner")
	active, err := host.GetRuntimeCapabilities(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := host.PlanRuntimeConfig(ctx, &PlanRuntimeConfigRequest{
		ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
		ConfigContent: string(content), ClientImpactPolicyVersion: uint32(box.RuntimeClientImpactPolicyExplicit),
	})
	if err != nil || !plan.Applicable {
		t.Fatalf("native addition was not applicable: %v %v", plan, err)
	}
	applyContext, cancel := context.WithCancel(ctx)
	defer cancel()
	releaseEntered, allowRelease := make(chan struct{}), make(chan struct{})
	var enterOnce, allowOnce sync.Once
	defer allowOnce.Do(func() { close(allowRelease) })
	var refused adapter.RuntimeTailscaleWriterScope
	if rejectSecond {
		platform.allowClaim = func(scope adapter.RuntimeTailscaleWriterScope) bool {
			if len(platform.owners) == 0 {
				return true
			}
			refused = scope
			return false
		}
	} else {
		// The first claim succeeds; cancellation precedes directory entry.
		platform.onClaim = cancel
	}
	platform.onRelease = func() {
		enterOnce.Do(func() { close(releaseEntered) })
		<-allowRelease
	}
	applied := make(chan error, 1)
	go func() {
		_, err := host.ApplyRuntimeConfig(applyContext, &ApplyRuntimeConfigRequest{
			ContractVersion: box.RuntimeConfigContractVersion, Expected: active.Active, ExpectedControlRevision: active.ControlRevision,
			PlanId: plan.PlanId, TransactionId: plan.TransactionId, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
		})
		applied <- err
	}()
	state := func() RuntimeOperationState {
		t.Helper()
		current, err := host.GetRuntimeConfigStatus(ctx, &RuntimeConfigStatusRequest{ContractVersion: box.RuntimeConfigContractVersion, RuntimeIncarnation: active.Active.Incarnation, TransactionId: plan.TransactionId})
		if err != nil {
			t.Fatal(err)
		}
		if current.Operation == nil {
			return RuntimeOperationState(-1)
		}
		return current.Operation.State
	}
	select {
	case <-releaseEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("aborted native addition never returned its claim")
	}
	// Hold the release well inside the 2-second native close bound.
	for held := time.Now(); time.Since(held) < 300*time.Millisecond; time.Sleep(time.Millisecond) {
		if state() == RuntimeOperationState_ABORTED_UNAPPLIED {
			t.Fatal("receipt settled ABORTED_UNAPPLIED while the native claim was still held")
		}
	}
	allowOnce.Do(func() { close(allowRelease) })
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for state() != RuntimeOperationState_ABORTED_UNAPPLIED {
		if time.Now().After(deadline) {
			t.Fatalf("aborted native addition settled as %v", state())
		}
		time.Sleep(time.Millisecond)
	}
	platform.mu.Lock()
	owners, releases, declined := len(platform.owners), append([]bool(nil), platform.releases...), refused
	platform.mu.Unlock()
	if owners != 0 || !reflect.DeepEqual(releases, []bool{rejectSecond}) ||
		(rejectSecond && (declined.Tag == "" || declined.Binding.ConfigDigest != plan.CandidateDigest)) {
		t.Fatalf("aborted addition left native claims %d with releases %v", owners, releases)
	}
	after, err := host.GetRuntimeCapabilities(ctx, nil)
	if err != nil || after.Active.Incarnation != active.Active.Incarnation ||
		after.Active.AppliedRevision != active.Active.AppliedRevision || after.Active.EffectiveDigest != active.Active.EffectiveDigest ||
		after.ControlRevision != active.ControlRevision {
		t.Fatalf("failed native admission changed the live runtime: %v %v", after, err)
	}
	if err := host.CloseService(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeTailscaleStartupCohortRetainsPhysicalChildrenAcrossStrictReload(t *testing.T) {
	host, config, state := runtimeTailscaleStartupFixture(t)
	var original []string
	for index := range 2 {
		cohort := startWithTailscaleCohort(t, host, config)
		if index == 1 {
			rows := host.snapshotTailscaleRetirementRuns()
			if row := rows[1].snapshot(); row.RunNonce != original[1] || !row.CensusComplete || row.Terminal == "Unknown" {
				t.Fatalf("strict Reload returned before the original initial child observer completed: %+v", row)
			}
		}
		if len(cohort.Parent.Nodes) != 0 || len(cohort.InitialChildren) != 1 {
			t.Fatalf("startup did not separate the original parent and physical child: %+v", cohort)
		}
		child := cohort.InitialChildren[0]
		if child.RunNonce == cohort.Parent.RunNonce || len(child.RunNonce) != 64 ||
			child.ConfigDigest == cohort.Parent.ConfigDigest || len(child.ConfigDigest) != 64 ||
			child.CensusComplete || child.Terminal != "Unknown" || len(child.Nodes) != 1 ||
			child.Nodes[0].Tag != "retained" || child.Nodes[0].StateDirectory != state ||
			child.Nodes[0].StateFile != filepath.Join(state, "tailscaled.state") {
			t.Fatalf("invalid original physical startup scope: %+v", child)
		}
		original = append(original, cohort.Parent.RunNonce, child.RunNonce)
	}
	if err := host.CloseService(); err != nil {
		t.Fatal(err)
	}
	if got := retirementExportNonces(t, host.ExportTailscaleStoreRetirement()); !reflect.DeepEqual(original, got) {
		t.Fatalf("original parent and physical child history changed: got %v, want %v", got, original)
	}
	for _, run := range host.snapshotTailscaleRetirementRuns() {
		if row := run.snapshot(); !row.CensusComplete || row.Terminal == "Unknown" {
			t.Fatalf("original retained startup census was not terminal: %+v", row)
		}
	}
}

func TestRuntimeTailscaleStartupCohortChecksCapacityBeforeDetachingOldCore(t *testing.T) {
	host, config, _ := runtimeTailscaleStartupFixture(t)
	t.Cleanup(func() {
		if err := host.CloseService(); err != nil {
			t.Error(err)
		}
	})
	startWithTailscaleCohort(t, host, config)
	original := host.instance
	host.tailscaleRetirementAccess.Lock()
	for len(host.tailscaleRetirementRuns) < maxTailscaleRetirementRuns-1 {
		history := completedEmptyRetirementRun(t)
		history.historyPinned = true
		host.tailscaleRetirementRuns = append(host.tailscaleRetirementRuns, history)
	}
	host.tailscaleRetirementAccess.Unlock()
	payload, err := host.StartOrReloadServiceWithTailscaleStartup(context.Background(), config, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "tailscale retirement census capacity") || payload != "" {
		t.Fatalf("only one slot remains for a parent and child: %q, %v", payload, err)
	}
	if host.instance != original || host.serviceStatus.Status != ServiceStatus_STARTED {
		t.Fatal("cohort admission rejected after stopping the original instance")
	}
	select {
	case <-original.closeFinished:
		t.Fatal("cohort admission closed the original instance")
	default:
	}
}

func runtimeTailscaleStartupFixture(t *testing.T) (*StartedService, string, string) {
	t.Helper()
	host, _ := retirementPureHost(t)
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")
	protocolTS.RegisterEndpoint(service.FromContext[adapter.EndpointRegistry](host.ctx).(*endpoint.Registry))
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(root, "state")
	config, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"endpoints": []map[string]any{{
			"type": "tailscale", "tag": "retained", "state_directory": state, "taildrop_directory": filepath.Join(root, "drop"),
			"hostname": "cohort-test", "control_url": "http://127.0.0.1:1", "on_demand": true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return host, string(config), state
}

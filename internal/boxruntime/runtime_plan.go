package boxruntime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	protocolGroup "github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
)

const (
	runtimePlanLimit        = 256
	runtimePlanStorageLimit = 128 << 20
	runtimeConfigByteLimit  = 4 << 20
	runtimePlanLifetime     = 5 * time.Minute
)

type runtimePlanRecord struct {
	plan                         RuntimeConfigPlan
	actor                        string
	options                      option.Options
	canonical                    []byte
	sources                      []runtimeSourceSnapshot
	selectorIntents              []RuntimeSelectorIntent
	idleBoundOutbounds           map[string]bool
	rootDigest                   [32]byte
	consumed                     bool
	operation                    *RuntimeConfigOperation
	fingerprint                  string
	inFlight                     bool
	storageCharge                int
	receiptExpires               int64
	awaitingOwnerAcknowledgement bool
	persistenceCallback          func(RuntimeIdentity, []byte) error
	persistenceRetrySafe         bool
	persistenceTailEntered       bool
	retryInFlight                bool
	persistenceUncertain         bool
	sourceDriverEpoch            uint64
	sourceProof                  *runtimeSourceApplyProof // private internal producer capability; never a wire flag
}

// Receipts retain the decision, not the configuration used for preparation.
func (c *runtimeCoordinator) releaseApplyInputsLocked(record *runtimePlanRecord) {
	// Private startup plans were never charged to this budget.
	if record.storageCharge != 0 {
		charge := runtimePlanSourceCharge(record.sources)
		record.storageCharge -= charge
		c.planStorage -= charge
	}
	record.options, record.sources, record.idleBoundOutbounds = option.Options{}, nil, nil
}

func runtimePlanSourceCharge(sources []runtimeSourceSnapshot) int {
	var charge int
	for _, source := range sources {
		charge += 2 * len(source.content)
	}
	return charge
}

type runtimeCoordinator struct {
	fakeIP                  *fakeip.Manager
	access                  sync.Mutex
	controlEffects          runtimeEffectGate
	ctx                     context.Context
	store                   *runtimegraph.Store
	active                  RuntimeIdentity
	exitIPProbeCancel       context.CancelFunc // guarded by access
	exitIPProbeUncertain    bool               // guarded by access
	options                 option.Options
	canonical               []byte
	durableDigest           string
	durableIdentity         RuntimeIdentity
	durableDesiredDigest    string
	durableDesiredRevision  string
	durableOwnerReload      bool
	persist                 func(RuntimeIdentity, []byte) error
	persistenceMode         string
	persistenceRetrySafe    bool
	pendingPersistence      *runtimePlanRecord
	configurationOwner      *runtimePlanRecord
	sourceLineage           *runtimeSourcePersistenceLineage
	sourceIntentEpoch       uint64
	sourceDriver            *runtimeSourcePersistenceDriver
	resources               []*runtimeResource
	retiredSelectors        []runtimeRetiredSelector // guarded by access
	plans                   map[string]*runtimePlanRecord
	planStorage             int
	sequence                uint64
	resourceSequence        uint64
	catalog                 map[adapter.RuntimeResourceID]*runtimeResource
	stable                  *runtimeResource
	reference               *route.RuntimeReferenceManager
	referenceReservation    adapter.RuntimeResourceLease
	stableReservation       adapter.RuntimeResourceLease
	ingressScope            *adapter.Scope
	ingressCloseOnce        sync.Once
	ingressCloseError       error
	gateway                 *route.RuntimeRouter
	trackers                route.RuntimeTrackers
	clashMode               *clashmode.Manager
	initialSources          []runtimeSourceSnapshot
	startupOptions          *option.Options // set while the graph lacks remote rule sets
	startupRevision         uint64
	currentSources          []runtimeSourceSnapshot
	rootDigest              [32]byte
	initialPhase            int
	initialRouter           *route.Router
	platformRequirements    route.RuntimeRequirements
	tunDependencies         map[string]string
	initialPrepared         *preparedRuntimeGraph
	pendingPrepared         *preparedRuntimeGraph
	stopped                 bool
	preparing               bool
	workDone                chan struct{}
	shutdownOnce            sync.Once
	shutdownDone            chan struct{}
	shutdownError           error
	shutdownDiagnosticPhase atomic.Uint32
	now                     func() time.Time
}

// runtimeRetiredSelector reaches registrations that outlive a replaced group's resource.
type runtimeRetiredSelector interface {
	Tag() string
	PrepareSelection(protocolGroup.SelectionTargets) (func(), func(), bool)
}

func newRuntimeCoordinator(ctx context.Context) (*runtimeCoordinator, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	incarnation := hex.EncodeToString(nonce[:])
	store, err := runtimegraph.NewStore(incarnation)
	if err != nil {
		return nil, err
	}
	return &runtimeCoordinator{ctx: ctx, store: store, active: RuntimeIdentity{Incarnation: incarnation}, plans: make(map[string]*runtimePlanRecord), catalog: make(map[adapter.RuntimeResourceID]*runtimeResource), shutdownDone: make(chan struct{}), now: time.Now}, nil
}

func runtimeDigest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

func cloneRuntimePlan(plan RuntimeConfigPlan) RuntimeConfigPlan {
	plan.Impacts = cloneRuntimeImpacts(plan.Impacts)
	plan.Errors = append([]RuntimePlanError(nil), plan.Errors...)
	for i := range plan.Errors {
		plan.Errors[i].DependencyPath = append([]string(nil), plan.Errors[i].DependencyPath...)
	}
	return plan
}

func cloneRuntimeImpacts(impacts []RuntimeImpact) []RuntimeImpact {
	result := append([]RuntimeImpact(nil), impacts...)
	for i := range result {
		result[i].AffectedSessionClasses = append([]string(nil), result[i].AffectedSessionClasses...)
	}
	return result
}

func cloneRuntimeOperation(operation RuntimeConfigOperation) RuntimeConfigOperation {
	if operation.RetirementState == "PENDING" || operation.RetirementState == "DRAINED" {
		for _, problem := range operation.Errors {
			// In-place TUN flow cleanup can be uncertain after the old graph
			// owners drain. Preserve the warning on the receipt.
			if problem.Code == "POST_COMMIT_FAILURE" && problem.Path == "inbounds" {
				operation.RetirementState = "UNKNOWN"
				break
			}
		}
	}
	if operation.RetirementState == "DRAINED" {
		for _, h := range operation.apiHandoffs {
			done, err := h.Status()
			if err != nil {
				operation.RetirementState = "UNKNOWN"
				break
			}
			if !done {
				operation.RetirementState = "DRAINING"
			}
		}
	}
	operation.Impacts = cloneRuntimeImpacts(operation.Impacts)
	operation.Errors = cloneRuntimePlan(RuntimeConfigPlan{Errors: operation.Errors}).Errors
	if operation.tunSessionReset != nil {
		if operation.tunSessionReset() {
			operation.Errors = append(operation.Errors, RuntimePlanError{Code: "TUN_SESSIONS_RESET", Path: "inbounds", Message: "TUN session state was targeted for reset; restoring the previous policy cannot restore interrupted sessions"})
		}
		operation.tunSessionReset = nil
	}
	return operation
}

// planRuntimeConfig receives a server-authenticated actor scope, never a client
// field or credential hash. Parsing and bounded source reads run outside guards.
func (s *Box) planRuntimeConfig(ctx context.Context, actor string, expected RuntimeIdentity, content []byte, selectorIntents ...RuntimeSelectorIntent) (RuntimeConfigPlan, error) {
	return s.planRuntimeConfigWithClientImpactPolicy(ctx, actor, expected, content, RuntimeClientImpactPolicyLegacy, selectorIntents...)
}

func (s *Box) planRuntimeConfigWithClientImpactPolicy(ctx context.Context, actor string, expected RuntimeIdentity, content []byte, version RuntimeClientImpactPolicyVersion, selectorIntents ...RuntimeSelectorIntent) (RuntimeConfigPlan, error) {
	return s.planRuntimeConfigInternal(ctx, actor, expected, content, version, nil, selectorIntents...)
}

func (s *Box) runtimeAPIHandoffPending() bool {
	for _, member := range s.service.Services() {
		if owner, ok := member.(interface{ RuntimeAPIHandoffPending() bool }); ok && owner.RuntimeAPIHandoffPending() {
			return true
		}
	}
	return false
}

// sourceProducer is an unexported capability, never a context value, RPC flag
// or actor-name shortcut. Public callers retain their original policy path.
func (s *Box) planRuntimeConfigInternal(ctx context.Context, actor string, expected RuntimeIdentity, content []byte, version RuntimeClientImpactPolicyVersion, sourceProducer *runtimeSourceProducer, selectorIntents ...RuntimeSelectorIntent) (RuntimeConfigPlan, error) {
	plan := RuntimeConfigPlan{ContractVersion: RuntimeConfigContractVersion, Expected: expected, ClientImpactPolicyVersion: version}
	if sourceProducer != nil && (actor != runtimeSourceProducerActor || version != RuntimeClientImpactPolicyExplicit || len(selectorIntents) != 0) {
		return plan, errors.New("invalid internal source planning scope")
	}
	if !runtimeClientImpactPolicySupported(version) {
		return plan, errors.New("unsupported client impact policy version")
	}
	if len(content) == 0 || len(content) > runtimeConfigByteLimit {
		return plan, errors.New("runtime config exceeds bounded input size")
	}
	coordinator := s.runtime
	if coordinator == nil {
		return plan, errors.New("runtime configuration adapter is unavailable")
	}
	if s.runtimeAPIHandoffPending() {
		return plan, errors.New("API handoff or cleanup remains pending; reconcile the original transaction")
	}
	coordinator.access.Lock()
	if coordinator.initialPhase != 2 || coordinator.stopped || coordinator.active != expected {
		coordinator.access.Unlock()
		return plan, errors.New("stale or stopped runtime")
	}
	// The graph is published before the stable ingress finishes starting.
	if !s.started.Load() {
		coordinator.access.Unlock()
		return plan, errors.New("runtime is still starting")
	}
	base := append([]byte(nil), coordinator.canonical...)
	parseContext := coordinator.ctx
	provisioned := coordinator.platformRequirements
	current := coordinator.resources
	currentSources := append([]runtimeSourceSnapshot(nil), coordinator.currentSources...)
	tunDependencies := coordinator.tunDependencies
	baseRootDigest := coordinator.rootDigest
	var sourcePlan *runtimeSourcePlan
	if sourceProducer != nil {
		var sourceErr error
		sourcePlan, sourceErr = coordinator.captureRuntimeSourcePlanLocked(sourceProducer, expected, content)
		if sourceErr != nil {
			coordinator.access.Unlock()
			return plan, sourceErr
		}
		defer sourcePlan.lease.Release()
		provisioned = sourcePlan.available
	}
	coordinator.access.Unlock()
	if err := ctx.Err(); err != nil {
		return plan, err
	}
	var options option.Options
	if err := json.UnmarshalContext(parseContext, append([]byte(nil), content...), &options); err != nil {
		// Parser errors can quote options containing credentials. The public plan
		// reports a bounded code; callers may use their local config validator.
		plan.Errors = []RuntimePlanError{{Code: "INVALID_CONFIG", Message: "configuration failed schema validation"}}
		return plan, nil
	}
	if options.DNS != nil {
		if err := options.DNS.ValidateOptimisticCache(); err != nil {
			plan.Errors = []RuntimePlanError{{Code: "INVALID_CONFIG", Path: "dns.optimistic", Message: err.Error()}}
			return plan, nil
		}
	}
	if _, err := localEndpointInboundTags(options); err != nil {
		plan.Errors = []RuntimePlanError{{Code: "INVALID_CONFIG", Path: "route.local_endpoint_inbound", Message: err.Error()}}
		return plan, nil
	}
	// Preserve the same explicit, immutable CLI log override in stored options.
	// DisableColor is json:"-" and is never a new wire/canonical field.
	runtimeResolveLogOverrides(parseContext, &options)
	selectorIntents = cloneRuntimeSelectorIntents(selectorIntents)
	if err := runtimeValidateSelectorIntents(options, selectorIntents); err != nil {
		plan.Errors = []RuntimePlanError{{Code: "INVALID_SELECTOR_INTENT", Path: "outbounds", Message: "selector target or member is invalid"}}
		return plan, nil
	}
	var selectionInterrupts map[string]bool
	if len(selectorIntents) > 0 {
		if err := coordinator.controlEffects.LockContext(ctx); err != nil {
			return plan, err
		}
		release, selectionErr := coordinator.lockRuntimeSelectorIntents(ctx, expected, selectorIntents)
		if selectionErr == nil {
			selectionInterrupts = runtimeSelectorSwitchInterrupts(selectorIntents, options, current)
		}
		if release != nil {
			release()
		}
		coordinator.controlEffects.Unlock()
		if selectionErr != nil {
			plan.Errors = []RuntimePlanError{{Code: "STALE_SELECTION", Path: "outbounds", Message: "confirmed selector winner changed"}}
			return plan, nil
		}
	}
	canonical, err := json.MarshalContext(parseContext, options)
	if err != nil {
		return plan, errors.New("cannot canonicalize runtime configuration")
	}
	if sourcePlan != nil && (len(selectorIntents) != 0 || !bytes.Equal(base, canonical)) {
		return plan, errors.New("source producer cannot edit the accepted configuration")
	}
	plan.CandidateDigest = runtimeDigest(canonical)
	if candidate, supplied := oomkiller.HostOptionsFromContext(ctx); supplied {
		active, _ := oomkiller.HostOptionsFromContext(parseContext)
		if candidate != active {
			const path = "services.oom-killer"
			plan.Errors = []RuntimePlanError{{Code: "RESTART_REQUIRED", Path: path, Message: "changing the host OOM policy requires an explicit application-managed restart"}}
			plan.Impacts = []RuntimeImpact{{Path: path, UpdateClass: "RESTART_REQUIRED", Reason: "host OOM policy changes", ReconnectRequired: true, AffectedSessionClasses: []string{"none; candidate not applied"}}}
			return plan, nil
		}
	}
	plan.Impacts, plan.Errors = runtimeConfigCompatibilityWithClientImpactPolicy(parseContext, base, canonical, options, version, s.logFactory)
	if len(plan.Errors) != 0 {
		return cloneRuntimePlan(plan), nil
	}
	if problems := s.runtimeClientFakeIPRangeProblems(options, uint32(version)); len(problems) > 0 {
		plan.Errors = problems
		plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: "dns.servers", UpdateClass: "RESTART_REQUIRED", Reason: "retained fake-IP range identity changes", ReconnectRequired: true})
		return cloneRuntimePlan(plan), nil
	}
	var trusted map[string]runtimeSourceSnapshot
	if runtimeHasRemoteSources(options) {
		session, sourceProblem := s.prepareRuntimeSourceDownload(expected, canonical, options)
		if sourceProblem != nil {
			plan.Errors = []RuntimePlanError{*sourceProblem}
			return cloneRuntimePlan(plan), nil
		}
		var downloadErr error
		trusted, downloadErr = runtimePrepareRemoteSources(ctx, options, plan.CandidateDigest, session)
		if downloadErr != nil {
			var inputLimit runtimeRemoteSourceInputLimitError
			var restart *runtimeEndpointRestartRequiredError
			if errors.As(downloadErr, &restart) && !errors.Is(downloadErr, errRuntimeCleanupIncomplete) {
				problem := restart.RuntimePlanError()
				plan.Errors = []RuntimePlanError{problem}
				plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: problem.Path, UpdateClass: "RESTART_REQUIRED", Reason: problem.Message, ReconnectRequired: true})
			} else if errors.As(downloadErr, &inputLimit) && !errors.Is(downloadErr, errRuntimeCleanupIncomplete) {
				plan.Errors = []RuntimePlanError{{Code: "INVALID_SOURCE", Path: fmt.Sprintf("route.rule_set[%d]", inputLimit)}}
			} else {
				plan.Errors = []RuntimePlanError{{Code: "SOURCE_PREPARATION_FAILED", Path: "route.rule_set", Message: "source bytes could not be prepared; active configuration unchanged"}}
			}
			return cloneRuntimePlan(plan), nil
		}
	}
	// Freeze sources before admitting an executable plan. The resulting options
	// are private decoded values and constructors never reread mutable inputs.
	sourceConfiguration := options
	options, sources, sourceDigest, sourceErrors := runtimeSnapshotSources(ctx, parseContext, options, trusted, currentSources...)
	if len(sourceErrors) != 0 {
		plan.Errors = sourceErrors
		return cloneRuntimePlan(plan), nil
	}
	requirements := route.RuntimeRequirementsFor(parseContext, common.PtrValueOrDefault(options.Route), common.PtrValueOrDefault(options.DNS))
	if sourcePlan != nil && !sourcePlan.covers(requirements) {
		plan.Errors = []RuntimePlanError{runtimeSourceConfirmationProblem("route", "source content requires a platform dependency outside the accepted current owner closure")}
		return cloneRuntimePlan(plan), nil
	}
	if !runtimePlatformRequirementsAvailableForPolicy(parseContext, provisioned, requirements, version) {
		plan.Errors = []RuntimePlanError{{Code: "RESTART_REQUIRED", Path: "route", DependencyPath: []string{"runtime.platform"}, Message: "candidate requires a platform resource not provisioned by the running instance"}}
		plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: "route", UpdateClass: "RESTART_REQUIRED", Reason: "additional platform resource required", ReconnectRequired: true})
		return cloneRuntimePlan(plan), nil
	}
	// Both signatures describe the same candidate, including the host inputs
	// captured when building its graph. Apply samples those inputs afresh.
	nodes, configs, graphErr := runtimeConfigNodes(parseContext, runtimeResolveGraphDefaults(options))
	var cohorts []runtimegraph.Cohort
	if graphErr == nil {
		cohorts, graphErr = runtimegraph.DependencyCohorts(nodes)
	}
	if graphErr != nil {
		plan.Errors = []RuntimePlanError{{Code: "INVALID_DEPENDENCY_GRAPH", Path: "inbounds", Message: "candidate physical dependency graph could not be validated"}}
		return plan, nil
	}
	candidateTun, _ := runtimeDependencySignatures(cohorts, configs)
	if runtimeTunDependencyChanges(tunDependencies, candidateTun) {
		if sourcePlan != nil {
			plan.Errors = []RuntimePlanError{runtimeSourceConfirmationProblem("inbounds", "source refresh cannot change captured TUN physical dependencies")}
			return cloneRuntimePlan(plan), nil
		}
		var beforeOptions option.Options
		if err := json.UnmarshalContext(parseContext, base, &beforeOptions); err != nil {
			return plan, errors.New("active TUN configuration unavailable")
		}
		if problems := runtimeClientTunDependencyProblems(parseContext, beforeOptions, options, tunDependencies, uint32(version)); len(problems) != 0 {
			plan.Errors = problems
			plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: "inbounds", UpdateClass: "RESTART_REQUIRED", Reason: "captured TUN physical dependency changes", ReconnectRequired: true})
			return plan, nil
		}
	}
	plan.DependencyDigest = runtimePlannedDependencyDigest(cohorts, sourceDigest)
	plannedRootDigest, rootErr := coordinator.runtimeCaptureRootDigest(ctx, expected)
	if rootErr != nil {
		coordinator.access.Lock()
		stale := coordinator.initialPhase != 2 || coordinator.stopped || coordinator.active != expected
		coordinator.access.Unlock()
		if stale {
			return RuntimeConfigPlan{}, errors.New("stale or stopped runtime")
		}
		plan.Errors = []RuntimePlanError{{Code: "ROOT_SNAPSHOT_UNAVAILABLE", Path: "certificate", Message: "root content could not be frozen; current configuration retained"}}
		return plan, nil
	}
	plan.DependencyDigest = runtimeDigest(append(append([]byte(plan.DependencyDigest), 0), plannedRootDigest[:]...))
	replaced, err := runtimeReplacementNames(nodes, configs, selectorIntents, plannedRootDigest, current)
	if err != nil {
		plan.Errors = []RuntimePlanError{{Code: "INVALID_DEPENDENCY_GRAPH", Message: "replacement ownership could not be validated"}}
		return cloneRuntimePlan(plan), nil
	}
	// The frozen rule sets used by Apply no longer carry their download paths.
	// Keep the dependency decision, but re-read interface state before publication.
	idleOutbounds := runtimeIdleBoundOutbounds(sourceConfiguration, nodes, replaced)
	if problems := runtimeValidateBoundInterfaces(parseContext, options, idleOutbounds); len(problems) > 0 {
		plan.Errors = problems
		return cloneRuntimePlan(plan), nil
	}
	if sourcePlan != nil {
		if problems := runtimeSourceReplacementProblems(configs, replaced); len(problems) != 0 {
			plan.Errors = problems
			return cloneRuntimePlan(plan), nil
		}
	}
	if problems, impacts := s.preflightRuntimeNodeReplacements(version, options, replaced); len(problems) > 0 {
		plan.Errors = problems
		for _, problem := range problems {
			plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: problem.Path, UpdateClass: "RESTART_REQUIRED", Reason: problem.Message, ReconnectRequired: true})
		}
		return cloneRuntimePlan(plan), nil
	} else {
		plan.Impacts = append(plan.Impacts, impacts...)
	}
	if problems, certErr := s.preflightRuntimeCertificates(ctx, options, replaced); certErr != nil {
		plan.Errors = []RuntimePlanError{{Code: "CERTIFICATE_PREFLIGHT_FAILED", Path: "certificate_providers", Message: "certificate resource identities could not be validated"}}
		return cloneRuntimePlan(plan), nil
	} else if len(problems) != 0 {
		plan.Errors = problems
		for _, problem := range problems {
			plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: problem.Path, UpdateClass: "RESTART_REQUIRED", Reason: problem.Message, ReconnectRequired: true})
		}
		return cloneRuntimePlan(plan), nil
	}
	if impacts, endpointErr := s.preflightRuntimeEndpoints(version, options, replaced); endpointErr != nil {
		var structured interface{ RuntimePlanError() RuntimePlanError }
		if errors.As(endpointErr, &structured) {
			problem := structured.RuntimePlanError()
			plan.Errors = []RuntimePlanError{problem}
			plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: problem.Path, UpdateClass: "RESTART_REQUIRED", Reason: problem.Message, ReconnectRequired: true})
		} else {
			plan.Errors = []RuntimePlanError{{Code: "ENDPOINT_PREFLIGHT_FAILED", Path: "endpoints", Message: "endpoint dependencies could not be prepared safely"}}
		}
		return cloneRuntimePlan(plan), nil
	} else {
		plan.Impacts = append(plan.Impacts, impacts...)
	}
	if len(selectorIntents) > 0 {
		encoded, _ := json.Marshal(selectorIntents)
		plan.DependencyDigest = runtimeDigest(append(append([]byte(plan.DependencyDigest), 0), encoded...))
		for _, intent := range selectorIntents {
			reason := "apply explicit selector target in the new graph"
			if intent.PinCurrentTCP {
				reason = "pin the confirmed TCP winner for both TCP and UDP in the new graph"
			}
			plan.Impacts = append(plan.Impacts, RuntimeImpact{Path: "outbounds", UpdateClass: "LOCAL_REPLACE", Reason: reason, AffectedSessionClasses: []string{"new admissions"}})
		}
	}
	if len(selectorIntents) == 0 {
		selectionInterrupts = runtimeSelectorSwitchInterrupts(nil, options, current)
	}
	plan.Impacts = append(plan.Impacts, runtimeSelectorRetirementImpacts(selectorIntents, configs, replaced, current, selectionInterrupts)...)
	plan.NoOp = plannedRootDigest == baseRootDigest && len(selectorIntents) == 0 && bytes.Equal(base, canonical) && runtimeEqualSourceSnapshots(currentSources, sources) && coordinator.runtimeNoOpDependenciesCurrent(ctx, expected, sources)
	if plan.NoOp {
		plan.Impacts = nil
	}
	plan.ImpactConfirmationRequired = runtimeImpactConfirmationRequired(version, plan.Impacts)
	var impactDocument any = struct {
		Impacts         []RuntimeImpact
		SelectorIntents []RuntimeSelectorIntent
	}{plan.Impacts, selectorIntents}
	if version != RuntimeClientImpactPolicyLegacy {
		impactDocument = struct {
			Impacts                    []RuntimeImpact
			SelectorIntents            []RuntimeSelectorIntent
			ClientImpactPolicyVersion  RuntimeClientImpactPolicyVersion
			ImpactConfirmationRequired bool
		}{plan.Impacts, selectorIntents, version, plan.ImpactConfirmationRequired}
	}
	impactBytes, err := json.Marshal(impactDocument)
	if err != nil {
		return plan, err
	}
	plan.ImpactDigest = runtimeDigest(impactBytes)
	if err := ctx.Err(); err != nil {
		return plan, err
	}
	coordinator.access.Lock()
	defer coordinator.access.Unlock()
	if coordinator.initialPhase != 2 || coordinator.stopped || coordinator.active != expected {
		return RuntimeConfigPlan{}, errors.New("stale or stopped runtime")
	}
	if sourceProducer != nil {
		if err := coordinator.checkRuntimeSourcePlanLocked(sourceProducer, expected, canonical); err != nil {
			return RuntimeConfigPlan{}, err
		}
		for _, impact := range plan.Impacts {
			if impact.ReconnectRequired || impact.UpdateClass == "RESTART_REQUIRED" {
				return RuntimeConfigPlan{}, errors.New("source refresh requires an explicit impact decision")
			}
		}
	}
	now := coordinator.now()
	for id, record := range coordinator.plans {
		deadline := record.plan.ExpiresAtUnixMilli
		if record.consumed {
			deadline = record.receiptExpires
		}
		unsafeCleanup := record.operation != nil && (record.operation.State == "ABORTED_DEGRADED" || record.operation.RetirementState == "UNKNOWN")
		if !unsafeCleanup && record != coordinator.pendingPersistence && record != coordinator.configurationOwner && !record.inFlight && !record.retryInFlight && deadline != 0 && now.UnixMilli() >= deadline {
			coordinator.planStorage -= record.storageCharge
			delete(coordinator.plans, id)
		}
	}
	intentBytes, _ := json.Marshal(selectorIntents)
	charge := len(content) + 2*len(canonical) + 2*len(intentBytes)
	charge += runtimePlanSourceCharge(sources)
	if charge > runtimePlanStorageLimit-coordinator.planStorage {
		return RuntimeConfigPlan{}, errors.New("runtime plan storage budget exhausted")
	}
	if len(coordinator.plans) >= runtimePlanLimit {
		return RuntimeConfigPlan{}, errors.New("runtime plan capacity exhausted")
	}
	if coordinator.sequence == math.MaxUint64 {
		return RuntimeConfigPlan{}, errors.New("runtime transaction sequence exhausted")
	}
	coordinator.sequence++
	identity := fmt.Sprintf("%s:%d", coordinator.active.Incarnation, coordinator.sequence)
	plan.PlanID = "plan:" + identity
	plan.TransactionID = "transaction:" + identity
	plan.ExpiresAtUnixMilli = now.Add(runtimePlanLifetime).UnixMilli()
	plan.Applicable = true
	coordinator.planStorage += charge
	record := &runtimePlanRecord{
		storageCharge: charge, plan: cloneRuntimePlan(plan), actor: actor,
		options: options, sources: sources, selectorIntents: selectorIntents,
		idleBoundOutbounds: idleOutbounds, rootDigest: plannedRootDigest,
		canonical: append([]byte(nil), canonical...),
	}
	if sourcePlan != nil {
		closure := *sourcePlan
		closure.lease = nil // metadata only; executable Apply must still match the current graph
		record.sourceProof = &runtimeSourceApplyProof{producer: sourceProducer, expected: expected, transactionID: plan.TransactionID, rootDigest: plannedRootDigest, tunDependencies: tunDependencies, closure: closure}
	}
	coordinator.plans[plan.TransactionID] = record
	return cloneRuntimePlan(plan), nil
}

package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"time"

	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	protocolGroup "github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing/service"
)

func (s *Box) PlanRuntimeConfig(ctx context.Context, actor string, expected RuntimeIdentity, content []byte) (RuntimeConfigPlan, error) {
	return s.planRuntimeConfig(ctx, actor, expected, content)
}

func (s *Box) PlanRuntimeConfigWithSelections(ctx context.Context, actor string, expected RuntimeIdentity, content []byte, intents []RuntimeSelectorIntent) (RuntimeConfigPlan, error) {
	return s.planRuntimeConfig(ctx, actor, expected, content, intents...)
}

// PlanRuntimeConfigWithClientImpactPolicy retains the same transaction ingress.
// The returned impact digest binds the recognized policy and required choice;
// Apply still requires the original authenticated actor and exact plan digest.
func (s *Box) PlanRuntimeConfigWithClientImpactPolicy(ctx context.Context, actor string, expected RuntimeIdentity, content []byte, intents []RuntimeSelectorIntent, version RuntimeClientImpactPolicyVersion) (RuntimeConfigPlan, error) {
	return s.planRuntimeConfigWithClientImpactPolicy(ctx, actor, expected, content, version, intents...)
}

func (s *Box) ApplyRuntimeConfig(ctx context.Context, actor string, request RuntimeConfigApply) (RuntimeConfigOperation, error) {
	return s.applyRuntimeConfig(ctx, actor, request)
}

func (p *RuntimeConfigPlan) applyRequest() RuntimeConfigApply {
	return RuntimeConfigApply{
		ContractVersion: RuntimeConfigContractVersion,
		PlanID:          p.PlanID, TransactionID: p.TransactionID, Expected: p.Expected,
		CandidateDigest: p.CandidateDigest, AcceptedImpactDigest: p.ImpactDigest,
	}
}

// The accepted fields are already stored on the immutable plan. Replay uses
// the same comparison, even after the live revision or the plan TTL changes.
func (c *runtimeCoordinator) applyRecordLocked(ctx context.Context, actor string, request RuntimeConfigApply) (*runtimePlanRecord, error) {
	record := c.plans[request.TransactionID]
	if record == nil || record.actor != actor || record.plan.PlanID != request.PlanID {
		return nil, errors.New("unknown or expired runtime plan")
	}
	matches := record.plan.applyRequest() == request
	if record.consumed {
		if !matches {
			return nil, errors.New("runtime transaction fingerprint conflict")
		}
		if record.operation == nil {
			return nil, errors.New("runtime outcome unavailable; reconcile active revision")
		}
		return record, nil
	}
	if !matches || c.stopped || c.initialPhase != 2 && c.startupOptions == nil || c.now().UnixMilli() >= record.plan.ExpiresAtUnixMilli {
		return nil, errors.New("runtime plan precondition changed")
	}
	return record, ctx.Err()
}

func (s *Box) applyRuntimeConfig(ctx context.Context, actor string, request RuntimeConfigApply) (result RuntimeConfigOperation, resultErr error) {
	if request.ContractVersion != RuntimeConfigContractVersion {
		return RuntimeConfigOperation{}, errors.New("unsupported runtime contract version")
	}
	coordinator := s.runtime
	if coordinator == nil {
		return RuntimeConfigOperation{}, errors.New("runtime configuration adapter unavailable")
	}
	coordinator.access.Lock()
	record, err := coordinator.applyRecordLocked(ctx, actor, request)
	var inputsChanged bool
	if err == nil && record.plan.NoOp && !record.consumed && !coordinator.preparing && coordinator.active == request.Expected {
		// File and root reads can block. Check the ticket before doing I/O and
		// again on return in case another caller completed the same transaction.
		sources := record.sources
		coordinator.access.Unlock()
		inputsChanged = !coordinator.runtimeNoOpDependenciesCurrent(ctx, request.Expected, sources)
		coordinator.access.Lock()
		record, err = coordinator.applyRecordLocked(ctx, actor, request)
	}
	if err != nil {
		coordinator.access.Unlock()
		return RuntimeConfigOperation{}, err
	}
	if record.consumed {
		operation := cloneRuntimeOperation(*record.operation)
		coordinator.access.Unlock()
		return operation, nil
	}
	startup := coordinator.startupOptions != nil
	if coordinator.preparing || coordinator.active != request.Expected || inputsChanged {
		if record.sourceProof != nil {
			coordinator.access.Unlock()
			return RuntimeConfigOperation{}, errors.New("runtime plan precondition changed")
		}
		// Consume the exact client ticket before exposing the rejection. A replay
		// cannot apply it after a competing operation finishes preparing.
		// Status reports the live identity separately from these receipt identities.
		record.consumed = true
		record.operation = &RuntimeConfigOperation{
			ContractVersion: RuntimeConfigContractVersion,
			TransactionID:   request.TransactionID,
			State:           "REJECTED_UNAPPLIED",
			PersistenceMode: coordinator.persistenceMode,
			Before:          request.Expected,
			Active:          request.Expected,
			CandidateDigest: record.plan.CandidateDigest,
			ImpactDigest:    record.plan.ImpactDigest,
			Errors:          []RuntimePlanError{{Code: "PLAN_PRECONDITION_CHANGED", Path: "runtime.apply", Message: "runtime plan precondition changed"}},
		}
		coordinator.releaseApplyInputsLocked(record)
		record.receiptExpires = coordinator.now().Add(runtimePlanLifetime).UnixMilli()
		operation := cloneRuntimeOperation(*record.operation)
		coordinator.access.Unlock()
		return operation, nil
	}
	// Stored Plan authority overrides any inherited private context value.
	ctx = context.WithValue(ctx, runtimeSourceApplyProofKey{}, record.sourceProof)
	if proof := record.sourceProof; proof != nil {
		if proof.transactionID != request.TransactionID || proof.expected != request.Expected || actor != runtimeSourceProducerActor {
			coordinator.access.Unlock()
			return RuntimeConfigOperation{}, errors.New("source plan authority changed")
		}
		if err := coordinator.checkRuntimeSourcePlanLocked(proof.producer, request.Expected, record.canonical); err != nil {
			coordinator.access.Unlock()
			return RuntimeConfigOperation{}, err
		}
		// Only the stored private capability selects this path. RPC/context
		// flags cannot upgrade a public plan or bypass the original producer Stop.
		requestContext, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(proof.producer.ctx, cancel)
		defer func() { stop(); cancel() }()
		ctx = context.WithValue(requestContext, runtimeSourceApplyProofKey{}, proof)
	}
	if len(record.selectorIntents) > 0 && coordinator.active.ControlRevision == math.MaxUint64 {
		coordinator.access.Unlock()
		return RuntimeConfigOperation{}, errors.New("runtime control revision exhausted")
	}
	if !record.plan.NoOp && coordinator.active.Revision == math.MaxUint64 {
		coordinator.access.Unlock()
		return RuntimeConfigOperation{}, errors.New("runtime graph revision exhausted")
	}
	if record.plan.NoOp {
		record.consumed = true
		state := "COMMITTED_DURABILITY_PENDING"
		durable := coordinator.durableIdentity == coordinator.active
		desiredDigest, desiredRevision := "", ""
		if durable {
			state = "COMMITTED"
			desiredDigest = coordinator.durableDesiredDigest
			desiredRevision = coordinator.durableDesiredRevision
		}
		coordinator.releaseApplyInputsLocked(record)
		record.operation = &RuntimeConfigOperation{ContractVersion: RuntimeConfigContractVersion, TransactionID: request.TransactionID, State: state, Before: coordinator.active, Active: coordinator.active, CandidateDigest: record.plan.CandidateDigest, ImpactDigest: record.plan.ImpactDigest, Durable: durable, PersistenceMode: coordinator.persistenceMode, OwnerReloadAcknowledged: durable && coordinator.durableOwnerReload, DesiredStateDigest: desiredDigest, DesiredStateRevision: desiredRevision, RetirementState: "DRAINED"}
		record.receiptExpires = coordinator.now().Add(runtimePlanLifetime).UnixMilli()
		operation := cloneRuntimeOperation(*record.operation)
		coordinator.access.Unlock()
		return operation, nil
	}
	if record.sourceProof == nil {
		if coordinator.sourceIntentEpoch == math.MaxUint64 {
			coordinator.access.Unlock()
			return RuntimeConfigOperation{}, errors.New("source owner intent epoch exhausted")
		}
		coordinator.sourceIntentEpoch++ // callback retry revocation, not accepted resource-lineage revocation
	}
	record.consumed = true
	record.inFlight = true
	record.operation = &RuntimeConfigOperation{ContractVersion: RuntimeConfigContractVersion, TransactionID: request.TransactionID, State: "PREPARING", PersistenceMode: coordinator.persistenceMode, Before: coordinator.active, Active: coordinator.active, CandidateDigest: record.plan.CandidateDigest, ImpactDigest: record.plan.ImpactDigest, Impacts: cloneRuntimeImpacts(record.plan.Impacts)}
	coordinator.pendingPrepared = nil
	coordinator.preparing = true
	currentSources := coordinator.currentSources
	coordinator.workDone = make(chan struct{})
	next := coordinator.active
	next.Revision++
	next.EffectiveDigest = record.plan.CandidateDigest
	if len(record.selectorIntents) > 0 {
		next.ControlRevision++
	}
	coordinator.access.Unlock()

	defer func() {
		coordinator.access.Lock()
		coordinator.pendingPrepared = nil
		coordinator.preparing = false
		close(coordinator.workDone)
		coordinator.access.Unlock()
	}()
	published := false
	var replacedSources []runtimeSourceSnapshot
	sources := record.sources
	if !startup && record.sourceProof == nil {
		// Between Plan and Apply a scheduled refresh can accept identical
		// bytes without advancing the revision. Keep its download metadata
		// for the next deadline and cache write, leaving the ticket intact.
		sources = slices.Clone(sources)
		for i := range sources {
			src := &sources[i]
			if src.remoteURL == "" {
				continue
			}
			for _, live := range currentSources {
				if src.identity == live.identity && src.digest == live.digest {
					src.updated = live.updated
					src.downloadDependencyDigest = live.downloadDependencyDigest
					break
				}
			}
		}
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			coordinator.access.Lock()
			pending := coordinator.pendingPrepared
			committed := published
			if committed {
				record.operation.RetirementState = "UNKNOWN"
				record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "POST_COMMIT_FAILURE", Message: "active revision published; reconcile operation status"})
			}
			if !committed {
				record.operation.State = "ABORTING_UNAPPLIED"
				record.operation.Errors = []RuntimePlanError{{Code: "PREPARATION_PANIC", Message: "candidate preparation failed"}}
			}
			result = cloneRuntimeOperation(*record.operation)
			coordinator.access.Unlock()
			if committed {
				// A published graph has its own reservations. Only release preparation's copy.
				pending.releaseConstruction()
			} else {
				if pending != nil {
					pending.abort()
					s.recordRuntimeCompensation(record, pending)
					s.recordRuntimeCertificateEffects(record, pending)
					s.recordRuntimeTunRestoration(record, pending)
				}
				go s.observeRuntimeAbort(record, pending)
			}
			resultErr = nil
		}
	}()
	// Only preparation work observes request cancellation. Committed component
	// contexts are constructed under coordinator.ctx by prepareRuntimeGraphWithSelections.
	prepared, prepareErr := s.prepareRuntimeGraphWithSelections(runtimeContextWithClientImpactPolicy(ctx, record.plan.ClientImpactPolicyVersion), next, record.options, record.selectorIntents, record.canonical, sources...)
	if prepareErr == nil && prepared.rootDigest != record.rootDigest {
		prepareErr = errors.New("root content changed after planning")
	}
	if prepareErr == nil {
		prepareErr = runtimeCheckSources(coordinator.ctx, sources)
	}
	if prepareErr == nil {
		prepareErr = ctx.Err()
	}
	// Startup completes its initial rule sets before accepting traffic.
	// Only a live plan needs to recheck bindings that were up at Plan.
	if prepareErr == nil && !startup && len(runtimeValidateBoundInterfaces(coordinator.ctx, record.options, record.idleBoundOutbounds)) > 0 {
		prepareErr = errors.New("requested outbound interface became unavailable")
	}
	var resumeReferences func()
	if prepareErr == nil && coordinator.reference != nil {
		pause, pauseErr := coordinator.reference.Pause(ctx)
		if pause != nil {
			resumeReferences = pause.Resume
			defer pause.Resume()
		}
		if pauseErr != nil {
			prepareErr = pauseErr
		}
	}
	var previous []*runtimeResource
	var groupRetirementEffects []func()
	current := make(map[*runtimeResource]bool)
	var operation RuntimeConfigOperation
	// Drain an already-admitted control effect before publishing. Waiting takes
	// no coordinator/admission guard; once held, publication and the effect's
	// current-identity check cannot pass each other.
	func() {
		if prepareErr == nil {
			if err := coordinator.controlEffects.LockContext(ctx); err != nil {
				prepareErr = err
			} else {
				defer coordinator.controlEffects.Unlock()
			}
		}
		if prepareErr == nil {
			prepareErr = prepared.stageRuntimeCertificates(ctx)
		}
		if prepareErr == nil {
			prepareErr = s.prepareRuntimePostBindEffects(ctx, prepared)
		}
		if prepareErr == nil {
			prepareErr = s.stageRuntimeIngress(ctx, prepared, record.plan.Impacts)
		}
		if prepareErr == nil {
			prepareErr = prepared.stageRuntimePostBindEffects(ctx)
		}
		if prepareErr == nil {
			release, selectionErr := coordinator.lockRuntimeSelectorIntents(ctx, request.Expected, record.selectorIntents)
			if release != nil {
				defer release()
			}
			if selectionErr != nil {
				prepareErr = selectionErr
			}
		}
		var publication runtimeFakeIPPublication
		defer func() {
			if err := publication.abort(); err != nil {
				prepared.fakeIPCompensationError = errors.Join(prepared.fakeIPCompensationError, err)
			}
		}()
		if prepared != nil {
			publication.apiHandoffs = prepared.apiHandoffs
			publication.selections = prepared.probeResets
			publication.logPublication = prepared.logPublication
			publication.dnsStores = prepared.dnsStores
			publication.endpoints = prepared.endpointTransaction
		}
		if prepareErr == nil {
			prepareErr = prepared.endpointTransaction.PreparePublication()
		}
		if prepareErr == nil && prepared.logChange != nil {
			publication.log, prepareErr = prepared.logChange.PreparePublication()
		}
		if prepareErr == nil {
			prepareErr = s.validateRuntimeTunPublication(ctx, prepared)
		}
		if prepareErr == nil {
			publication.commit, prepareErr = prepared.fenceRuntimeFakeIP(ctx)
			if prepareErr == nil && prepared.tunTransaction != nil {
				publication.tun, prepareErr = prepared.tunTransaction.PreparePublication()
			}
			if prepareErr == nil && prepared.listenerTransaction != nil {
				publication.listeners, prepareErr = prepared.listenerTransaction.PreparePublication()
			}
		}
		if prepareErr == nil {
			prepareErr = prepared.validateRuntimeCertificateClaims()
		}
		coordinator.access.Lock()
		defer coordinator.access.Unlock()
		if prepareErr == nil && (coordinator.stopped || coordinator.active != request.Expected) {
			prepareErr = errors.New("runtime changed during preparation")
		}
		if prepareErr == nil {
			prepareErr = ctx.Err()
		}
		if prepareErr == nil && runtimeSourceOnlyRecord(record) {
			prepareErr = coordinator.checkSourcePersistenceBaseLocked(record.sourceProof.closure.persistenceBase)
		}
		if prepareErr == nil {
			previous = coordinator.resources
			for _, resource := range prepared.resources {
				current[resource] = true
			}
			retired := coordinator.retiringGroups(previous, current)
			if len(retired) != 0 {
				var mark func()
				selectionInterrupts := runtimeSelectorSwitchInterrupts(record.selectorIntents, record.options, previous)
				mark, groupRetirementEffects = coordinator.prepareRetiredSelections(prepared.view, retired, "", selectionInterrupts)
				publication.selections = append(publication.selections, mark)
			}
			_, prepareErr = publication.publish(coordinator.store, request.Expected.graphRevision(), prepared.graph)
			if prepareErr == nil {
				published = true
				prepared.published = true
				coordinator.resources = append([]*runtimeResource(nil), prepared.resources...)
				for _, resource := range prepared.resources {
					resource.networkReady = true
				}
				coordinator.rootDigest = prepared.rootDigest
				coordinator.tunDependencies = prepared.tunDependencies
				coordinator.options = record.options
				replacedSources = coordinator.currentSources
				coordinator.currentSources = sources
				coordinator.canonical = append([]byte(nil), record.canonical...)
				coordinator.active = next
				coordinator.pendingPersistence = nil
				if !runtimeSourceOnlyRecord(record) {
					coordinator.sourceLineage = nil
					if coordinator.persist != nil && !startup {
						coordinator.configurationOwner = record
					} else {
						coordinator.configurationOwner = nil
					}
				}
				if startup {
					coordinator.startupOptions = nil
					coordinator.startupRevision = next.Revision
					coordinator.initialPhase = 2
				}
				record.sourceDriverEpoch = coordinator.sourceIntentEpoch
				record.operation.apiHandoffs = prepared.apiHandoffs
				record.operation.Active = next
				record.operation.State = "COMMITTED_DURABILITY_PENDING"
				record.operation.RetirementState = "PENDING"
				if prepared.tunTransaction != nil && prepared.tunTransaction.ReclassificationError() != nil {
					record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "POST_COMMIT_FAILURE", Path: "inbounds", Message: "active configuration committed; cleanup of reclassified TUN flows remains unconfirmed"})
				}
				coordinator.cancelRuntimeExitIPProbeLocked()
				if coordinator.clashMode != nil {
					coordinator.clashMode.RuntimeReplaceModes(clashmode.CalculateModeList(record.options))
				}
				if runtimeSourceOnlyRecord(record) {
					// Complete the resource receipt and child lineage before controls
					// can advance the published identity. A post-publication invariant
					// failure remains committed/uncertain; it is never an abort.
					if settleErr := coordinator.settleSourceOnlyLocked(record, next); settleErr != nil {
						record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "SOURCE_PERSISTENCE_SCOPE_CHANGED", Message: "source resources published; base evidence remains unconfirmed"})
					}
				}
			}
		}
		if prepareErr != nil {
			record.operation.State = "ABORTING_UNAPPLIED"
			record.operation.Errors = runtimePreparationErrors(prepareErr)
		}
		coordinator.releaseApplyInputsLocked(record)
		operation = cloneRuntimeOperation(*record.operation)
	}()
	if prepareErr != nil {
		s.logger.Warn("runtime candidate was not published: ", prepareErr)
		if prepared != nil {
			prepared.abort()
			s.recordRuntimeListenerRestoration(record, prepared)
			s.recordRuntimeCompensation(record, prepared)
			s.recordRuntimeCertificateEffects(record, prepared)
			s.recordRuntimeTunRestoration(record, prepared)
			s.recordRuntimePostBindEffects(record, prepared)
		}
		go s.observeRuntimeAbort(record, prepared)
		coordinator.access.Lock()
		operation = cloneRuntimeOperation(*record.operation)
		coordinator.access.Unlock()
		return operation, nil
	}
	// Publication has released every graph/control guard. Resume references
	// before native retirement, which may join callbacks against the new graph.
	if resumeReferences != nil {
		resumeReferences()
	}
	var listenerRetirementErr error
	if prepared.listenerTransaction != nil {
		if retirement := prepared.listenerTransaction.Retirement(); retirement != nil {
			listenerRetirementErr = retirement.RetirePrevious()
		}
	}
	if listenerRetirementErr != nil {
		coordinator.access.Lock()
		record.operation.RetirementState = "UNKNOWN"
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "LISTENER_RETIREMENT_FAILED", Path: "inbounds", Message: "active configuration committed; previous listener retirement remains unconfirmed"})
		coordinator.access.Unlock()
	}
	if prepared.fakeIPMigration != nil {
		prepared.fakeIPMigration.ActivatePersistence()
	}
	s.cacheRuntimeSources(replacedSources, sources)
	service.PtrFromContext[urltest.HistoryStorage](coordinator.ctx).SetRuntimeActiveHistories(prepared.view.runtimeActiveHistories())
	prepared.releaseConstruction()
	for _, activate := range prepared.activate {
		activate()
	}
	var retired []*runtimeResource
	for _, resource := range previous {
		if current[resource] {
			continue
		}
		if resource.stop != nil {
			resource.stop()
		}
		resource.owner.Seal()
		retired = append(retired, resource)
	}
	for _, closePrevious := range groupRetirementEffects {
		closePrevious()
	}
	s.logger.Info("runtime candidate published: revision=", next.Revision, " created=", len(prepared.created), " reused=", len(prepared.resources)-len(prepared.created), " retired=", len(retired), " ", runtimeMemoryReport())
	coordinator.access.Lock()
	persist := coordinator.persist
	coordinator.access.Unlock()
	if !runtimeSourceOnlyRecord(record) && persist != nil && !startup {
		// All fallible durability work stays outside the publication guard.
		coordinator.access.Lock()
		record.persistenceCallback = persist
		record.persistenceRetrySafe = coordinator.persistenceRetrySafe
		record.persistenceTailEntered = true
		if coordinator.active == next && (record.persistenceRetrySafe || coordinator.persistenceMode == "app_authoritative_regeneration") {
			coordinator.pendingPersistence = record
		}
		coordinator.access.Unlock()
		persistErr := coordinator.persistRuntimeTransaction(coordinator.ctx, next, record.canonical, record.selectorIntents, persist)
		coordinator.access.Lock()
		record.persistenceUncertain = runtimePersistenceUncertain(persistErr)
		var ownerPending *RuntimeOwnerAcknowledgementRequiredError
		if errors.As(persistErr, &ownerPending) && ownerPending.Mode == "app_authoritative_regeneration" && coordinator.persistenceMode == ownerPending.Mode {
			record.awaitingOwnerAcknowledgement = true
			record.operation.OwnerReloadAcknowledged = true
			record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "OWNER_ACKNOWLEDGEMENT_REQUIRED", Message: "owner reload content accepted; authoritative desired-state acknowledgement pending"})
		} else if persistErr == nil && coordinator.persistenceMode != "app_authoritative_regeneration" {
			record.operation.State = "COMMITTED"
			record.operation.Durable = true
			if coordinator.persistenceMode == "exact_configuration_file" {
				record.canonical = nil // durable replays use the receipt; the coordinator owns the live bytes
			}
			coordinator.durableDigest = next.EffectiveDigest
			coordinator.durableIdentity = next
			coordinator.durableDesiredDigest = ""
			coordinator.durableDesiredRevision = ""
			coordinator.durableOwnerReload = false
			if coordinator.configurationOwner == record {
				coordinator.configurationOwner = nil
			}
		} else {
			record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "PERSISTENCE_FAILED", Message: "active configuration committed; owner persistence acknowledgement pending"})
		}
		if coordinator.pendingPersistence == record && (record.operation.Durable || (!record.persistenceRetrySafe && !record.awaitingOwnerAcknowledgement)) {
			coordinator.pendingPersistence = nil
		}
		s.registerOriginalExactSourceTailLocked(record)
		coordinator.access.Unlock()
	}
	go s.observeRuntimeRetirement(record, retired, listenerRetirementErr, prepared.endpointTransaction.tailscale, prepared.logChange)
	coordinator.access.Lock()
	operation = cloneRuntimeOperation(*record.operation)
	coordinator.access.Unlock()
	return operation, nil
}

func runtimePreparationErrors(err error) []RuntimePlanError {
	problems := []RuntimePlanError{{Code: "PREPARATION_FAILED", Message: "candidate was not published"}}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		problems = append(problems, RuntimePlanError{Code: "PREPARATION_DEADLINE_EXCEEDED", Message: "candidate preparation deadline exceeded before publication"})
	case errors.Is(err, context.Canceled):
		problems = append(problems, RuntimePlanError{Code: "PREPARATION_CANCELED", Message: "candidate preparation canceled before publication"})
	case errors.Is(err, openconnect.ErrInteractiveAuthRequired):
		problems = append(problems, RuntimePlanError{Code: "INTERACTIVE_AUTH_REQUIRED", Path: "endpoints", Message: "OpenConnect requires interactive authentication before handoff"})
	}
	var structured interface{ RuntimePlanError() RuntimePlanError }
	if errors.As(err, &structured) {
		problems = append(problems, structured.RuntimePlanError())
	}
	return problems
}

func (c *runtimeCoordinator) retiringGroups(previous []*runtimeResource, current map[*runtimeResource]bool) []runtimeRetiredSelector {
	retired := slices.Clip(c.retiredSelectors)
	for _, resource := range previous {
		if current[resource] {
			continue
		}
		for _, component := range resource.components {
			if outbound, ok := component.outbound.(interface {
				RuntimeRetiredConnections() *protocolGroup.RetiredConnections
			}); ok {
				if connections := outbound.RuntimeRetiredConnections(); connections != nil {
					retired = append(retired, connections)
				}
			}
		}
	}
	return retired
}

// Prepare before publishing. Only the infallible marks run at the admission
// boundary. A child switch may also change the leaf of a retired parent.
func (c *runtimeCoordinator) prepareRetiredSelections(view *runtimeView, candidates []runtimeRetiredSelector, changed string, selectionInterrupts map[string]bool) (func(), []func()) {
	var marks, effects []func()
	var source protocolGroup.SelectionTargets
	if changed != "" {
		outbound, _ := view.outbounds.Outbound(changed)
		source, _ = protocolGroup.RuntimeSelectionTargets(outbound)
	}
	var retained []runtimeRetiredSelector
	for _, retired := range candidates {
		outbound, exists := view.outbounds.Outbound(retired.Tag())
		if !exists {
			continue
		}
		targets, ok := protocolGroup.RuntimeSelectionTargets(outbound)
		if !ok {
			continue
		}
		if changed != "" {
			targets.InterruptExternal = source.InterruptExternal
		} else if interrupt, ok := selectionInterrupts[retired.Tag()]; ok {
			targets.InterruptExternal = interrupt
		}
		mark, closePrevious, live := retired.PrepareSelection(targets)
		if mark != nil {
			marks = append(marks, mark)
		}
		if live {
			retained = append(retained, retired)
		}
		if closePrevious != nil {
			effects = append(effects, closePrevious)
		}
	}
	return func() {
		for _, mark := range marks {
			mark()
		}
		c.retiredSelectors = retained
	}, effects
}

func (s *Box) observeRuntimeAbort(record *runtimePlanRecord, prepared *preparedRuntimeGraph) {
	var err error
	if prepared != nil {
		err = waitRuntimeResources(context.Background(), prepared.created)
	}
	s.runtime.access.Lock()
	defer s.runtime.access.Unlock()
	if err == nil {
		if prepared != nil && ((prepared.listenerRestoration != nil && !prepared.listenerRestoration.Restored) || prepared.compensationError != nil || prepared.certCompensationError != nil || prepared.fakeIPCompensationError != nil || prepared.externalEffectsAttempted || prepared.tunRestorationError != nil || prepared.postBindError != nil) {
			record.operation.State = "ABORTED_DEGRADED"
		} else {
			record.operation.State = "ABORTED_UNAPPLIED"
		}
		record.inFlight = false
		record.receiptExpires = s.runtime.now().Add(runtimePlanLifetime).UnixMilli()
	}
	// Sticky cleanup failures retain the charged record and uncertain resources.
}

func (s *Box) observeRuntimeRetirement(record *runtimePlanRecord, resources []*runtimeResource, listenerRetirementErr error, tailscale *runtimeTailscaleEndpointTransaction, logChanges ...*log.RuntimeOptionsChange) {
	started := time.Now()
	s.runtime.access.Lock()
	// The resources being retired belong to the generation this apply replaced.
	retiredRevision := record.operation.Before.Revision
	s.runtime.access.Unlock()
	err := listenerRetirementErr
	for _, change := range logChanges {
		if change != nil {
			err = errors.Join(err, change.Retire(context.Background()))
		}
	}
	var waitErr error
	for {
		waitContext, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		waitErr = errors.Join(waitRuntimeResources(waitContext, resources), tailscale.waitWriterRetirements(waitContext))
		timedOut := errors.Is(waitContext.Err(), context.DeadlineExceeded) && errors.Is(waitErr, context.DeadlineExceeded)
		cancel()
		if !timedOut {
			break
		}
		open := 0
		for _, resource := range resources {
			select {
			case <-resource.owner.Closed():
			default:
				open++
			}
		}
		s.logger.Warn("runtime retirement still draining: retired_revision=", retiredRevision, " open=", open, "/", len(resources), " elapsed=", time.Since(started).Round(time.Second), " ", runtimeMemoryReport())
		if !tailscale.retiringWriters() {
			waitErr = waitRuntimeResources(context.Background(), resources)
			break
		}
	}
	err = errors.Join(err, waitErr)
	var state string
	defer func() {
		s.logger.Info("runtime retirement ", state, ": retired_revision=", retiredRevision, " retired=", len(resources), " elapsed=", time.Since(started).Round(time.Millisecond), " ", runtimeMemoryReport())
	}()
	// Return the retired generation's pages after the coordinator lock is released.
	defer debug.FreeOSMemory()
	s.runtime.access.Lock()
	defer s.runtime.access.Unlock()
	// A prior post-commit failure is sticky even when resource draining later
	// succeeds; application completion cannot certify native listener release.
	if err != nil || record.operation.RetirementState == "UNKNOWN" {
		record.operation.RetirementState = "UNKNOWN"
	} else {
		record.operation.RetirementState = "DRAINED"
		record.inFlight = false
		record.receiptExpires = s.runtime.now().Add(runtimePlanLifetime).UnixMilli()
	}
	state = record.operation.RetirementState
}

// runtimeMemoryReport is the Go runtime's memory in KiB for hot-apply logs.
func runtimeMemoryReport() string {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/sched/goroutines:goroutines"},
	}
	metrics.Read(samples)
	return fmt.Sprintf("go_kib objects=%d unused=%d free=%d released=%d stacks=%d total=%d goroutines=%d",
		samples[0].Value.Uint64()>>10, samples[1].Value.Uint64()>>10, samples[2].Value.Uint64()>>10,
		samples[3].Value.Uint64()>>10, samples[4].Value.Uint64()>>10, samples[5].Value.Uint64()>>10, samples[6].Value.Uint64())
}

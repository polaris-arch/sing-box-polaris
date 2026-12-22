package boxruntime

import (
	"context"
	"errors"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

func (s *Box) runtimeStableStage(stage adapter.StartStage) error {
	scope := s.runtime.stable.scope
	if stage != adapter.StartStateStarted {
		for _, internal := range s.internalService {
			if err := scope.Start(internal.Name(), internal, stage); err != nil {
				return err
			}
		}
	}
	for _, component := range []boxComponent{{"network", s.network}, {"connection", s.connection}} {
		if err := scope.Start(component.name, component.lifecycle, stage); err != nil {
			return err
		}
	}
	if stage != adapter.StartStateStart {
		return s.startHostOOMKiller(stage)
	}
	return nil
}

func (s *Box) startHostOOMKiller(stage adapter.StartStage) error {
	if s.hostOOMKiller == nil {
		return nil
	}
	name := fmt.Sprintf("service/%s[%s]", C.TypeOOMKiller, s.hostOOMKiller.Tag())
	return s.hostOOMKillerScope.Start(name, s.hostOOMKiller, stage)
}

func (s *Box) preStartRuntime() error {
	c := s.runtime
	c.access.Lock()
	if c.initialPhase >= 1 {
		c.access.Unlock()
		return nil
	}
	if c.stopped || c.preparing {
		c.access.Unlock()
		return errors.New("runtime startup unavailable")
	}
	c.preparing = true
	c.workDone = make(chan struct{})
	c.access.Unlock()
	succeeded := false
	defer func() {
		c.access.Lock()
		c.preparing = false
		close(c.workDone)
		if succeeded {
			c.initialPhase = 1
		}
		c.access.Unlock()
	}()
	if err := s.logFactory.Start(); err != nil {
		return err
	}
	c.stable.scope.Add(s.logFactory.Close)
	debugServer, err := s.startDebug()
	if err != nil {
		return err
	}
	if debugServer != nil {
		c.stable.scope.Add(debugServer.Close)
	}
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart} {
		if err := s.runtimeStableStage(stage); err != nil {
			return err
		}
		if err := s.startRuntimeGraphStage(c.initialPrepared, stage); err != nil {
			return err
		}
	}
	succeeded = true
	return nil
}

func (s *Box) startRuntime() error {
	if err := s.preStartRuntime(); err != nil {
		return err
	}
	c := s.runtime
	c.access.Lock()
	started := c.initialPhase == 2
	c.access.Unlock()
	if started {
		return nil
	}
	if err := s.startInitialRuntimeGraph(); err != nil {
		return err
	}
	if c.startupOptions != nil {
		if err := s.loadStartupRuleSets(); err != nil {
			return err
		}
	}
	// Stable API ingress starts only after graph admission. Its subscriptions
	// are canceled during ingress cleanup before waiting for graph leases.
	for _, stage := range adapter.ListStartStages {
		if err := c.ingressScope.Start("service", s.service, stage); err != nil {
			return err
		}
	}
	// Graph admission is ready before listeners can accept their first flow.
	for _, stage := range adapter.ListStartStages {
		if err := c.ingressScope.Start("inbound", s.inbound, stage); err != nil {
			return err
		}
	}
	return nil
}

func (s *Box) startInitialRuntimeGraph() error {
	c := s.runtime
	c.access.Lock()
	if c.stopped || c.preparing {
		c.access.Unlock()
		return errors.New("runtime startup unavailable")
	}
	c.preparing = true
	c.workDone = make(chan struct{})
	c.access.Unlock()
	defer func() { c.access.Lock(); c.preparing = false; close(c.workDone); c.access.Unlock() }()
	// Like the legacy service, the host timer starts at Start, after PreStart
	// and before post-start admissions.
	if err := s.startHostOOMKiller(adapter.StartStateStart); err != nil {
		return err
	}
	for _, stage := range []adapter.StartStage{adapter.StartStatePostStart, adapter.StartStateStarted} {
		if err := s.startRuntimeGraphStage(c.initialPrepared, stage); err != nil {
			return err
		}
		if err := s.runtimeStableStage(stage); err != nil {
			return err
		}
	}
	if err := c.reference.Start(adapter.StartStateStarted, c.stable.scope); err != nil {
		return err
	}
	prepared := c.initialPrepared
	// The App passes its choices only as selector defaults, so a cold start
	// applies them as intents and never judges a stale cached choice.
	var intents []RuntimeSelectorIntent
	for _, outbound := range prepared.options.Outbounds {
		if selector, ok := outbound.Options.(*option.SelectorOutboundOptions); ok && outbound.Type == C.TypeSelector && selector.Default != "" && !selector.EphemeralPoolProbe {
			intents = append(intents, RuntimeSelectorIntent{Group: outbound.Tag, Selected: selector.Default})
		}
	}
	if err := s.applyRuntimeSelectorIntents(prepared, intents); err != nil {
		return err
	}
	var endpointErr error
	prepared.endpointTransaction, endpointErr = s.stageRuntimeEndpoints(c.ctx, prepared)
	if endpointErr != nil {
		return endpointErr
	}
	if err := s.sealRuntimeGraph(prepared); err != nil {
		return err
	}
	if err := runtimeCheckSources(c.ctx, c.initialSources); err != nil {
		return err
	}
	if err := prepared.stageRuntimeCertificates(c.ctx); err != nil {
		return err
	}
	if err := s.prepareRuntimePostBindEffects(c.ctx, prepared); err != nil {
		return err
	}
	if err := s.stageRuntimeIngress(c.ctx, prepared, nil); err != nil {
		return err
	}
	if err := prepared.stageRuntimePostBindEffects(c.ctx); err != nil {
		return err
	}
	if err := s.validateRuntimeTunPublication(c.ctx, prepared); err != nil {
		return err
	}
	commit, err := prepared.fenceRuntimeFakeIP(c.ctx)
	if err != nil {
		return err
	}
	if err := prepared.endpointTransaction.PreparePublication(); err != nil {
		return err
	}
	publication := runtimeFakeIPPublication{logPublication: prepared.logPublication, commit: commit, dnsStores: prepared.dnsStores, endpoints: prepared.endpointTransaction}
	defer func() { publication.abort() }()
	if prepared.tunTransaction != nil {
		publication.tun, err = prepared.tunTransaction.PreparePublication()
		if err != nil {
			return err
		}
	}
	if prepared.listenerTransaction != nil {
		publication.listeners, err = prepared.listenerTransaction.PreparePublication()
		if err != nil {
			return err
		}
	}
	if err := prepared.validateRuntimeCertificateClaims(); err != nil {
		return err
	}
	c.access.Lock()
	if c.stopped {
		c.access.Unlock()
		return errors.New("runtime stopped during startup")
	}
	_, err = publication.publish(c.store, c.active.graphRevision(), prepared.graph)
	if err == nil {
		prepared.published = true
		c.resources = append([]*runtimeResource(nil), prepared.resources...)
		c.rootDigest = prepared.rootDigest
		c.tunDependencies = prepared.tunDependencies
		for _, resource := range prepared.resources {
			resource.networkReady = true
		}
		c.active = RuntimeIdentity{Incarnation: prepared.view.identity.Incarnation, Revision: prepared.view.identity.Revision, EffectiveDigest: runtimeDigest(c.canonical)}
	}
	c.access.Unlock()
	if err != nil {
		return err
	}
	if prepared.fakeIPMigration != nil {
		prepared.fakeIPMigration.ActivatePersistence()
	}
	service.PtrFromContext[urltest.HistoryStorage](c.ctx).SetRuntimeActiveHistories(prepared.view.runtimeActiveHistories())
	prepared.releaseConstruction()
	for _, activate := range prepared.activate {
		activate()
	}
	if err := c.reference.Activate(); err != nil {
		return err
	}
	// Graph admission is ready before external API/listener work can enter.
	for _, internal := range s.internalService {
		if err := c.stable.scope.Start(internal.Name(), internal, adapter.StartStateStarted); err != nil {
			return err
		}
	}
	c.access.Lock()
	provisioned := c.initialRouter.RuntimeProvisionedRequirements(c.platformRequirements)
	// The cold-start platform only borrows stable providers. A requested monitor
	// that failed to start must not satisfy a later graph merely because its
	// requirement fingerprint is unchanged: quarantine it from reuse.
	if !runtimeSourceRequirementsCovered(provisioned, c.platformRequirements) {
		for _, resource := range c.resources {
			if resource.components["platform-runtime"] != nil {
				resource.fingerprint = "bootstrap:" + resource.fingerprint
			}
		}
	}
	c.platformRequirements = provisioned
	c.initialPrepared = nil
	c.initialSources = nil
	if c.pendingPrepared == prepared {
		c.pendingPrepared = nil
	}
	if c.startupOptions == nil {
		c.initialPhase = 2
	}
	c.access.Unlock()
	return nil
}

// This outer-scope cleanup seals admission and cancels producer roots. Stable
// OS/process dependencies close only when every dependent resource has actually
// drained. An observation timeout retains the catalog and reports uncertainty.
func (s *Box) closeRuntimeResources() error {
	timeout := &runtimeCleanupObservationTimeout{s.runtime}
	ctx, cancel := context.WithTimeoutCause(context.Background(), C.StopTimeout, timeout)
	defer cancel()
	err := s.closeRuntimeResourcesContext(ctx)
	if err == timeout {
		return timeout
	}
	return runtimeCleanupResult(err)
}

var errRuntimeCleanupIncomplete = errors.New("runtime resource cleanup remains unconfirmed")

type runtimeCleanupObservationTimeout struct {
	runtime *runtimeCoordinator
}

func (*runtimeCleanupObservationTimeout) Error() string {
	return errRuntimeCleanupIncomplete.Error() + ": observation deadline exceeded"
}

func (*runtimeCleanupObservationTimeout) Unwrap() error { return errRuntimeCleanupIncomplete }

// ConfirmRuntimeCleanup may replace only the observation timeout from this
// Box. Scope.Close has already run the other cleanups and their results stand.
// ctx bounds the wait; it cannot undo a cleanup that has already finished.
func ConfirmRuntimeCleanup(ctx context.Context, s *Box, closeErr error) error {
	if closeErr == nil {
		return nil
	}
	members := E.Expand(closeErr)
	for index, member := range members {
		timeout, ok := member.(*runtimeCleanupObservationTimeout)
		if !ok || timeout.runtime != s.runtime {
			continue
		}
		select {
		case <-timeout.runtime.shutdownDone:
		case <-ctx.Done():
			select {
			case <-timeout.runtime.shutdownDone:
			default:
				return closeErr
			}
		}
		members[index] = runtimeCleanupResult(timeout.runtime.shutdownError)
		return E.Errors(members...)
	}
	return closeErr
}

// Scope.Close expands multi-error members before filtering closed/canceled
// errors. Keep the uncertainty separate, even if the worker's cause is filtered.
func runtimeCleanupResult(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", errRuntimeCleanupIncomplete, err)
}

// Observer cancellation never cancels the independently owned cleanup.
func (s *Box) closeRuntimeResourcesContext(ctx context.Context) error {
	c := s.runtime
	c.shutdownOnce.Do(func() {
		// Seal observer admission before the graph store. A just-admitted
		// census can then distinguish shutdown from a broken current view.
		if c.reference != nil {
			c.reference.Stop()
		}
		c.access.Lock()
		c.stopped = true
		c.cancelRuntimeExitIPProbeLocked()
		if c.sourceDriver != nil {
			c.sourceDriver.cancel()
		}
		c.store.Seal()
		var workDone <-chan struct{}
		if c.preparing {
			workDone = c.workDone
		}
		c.access.Unlock()
		// Stop process-wide OOM monitoring even when ingress or a retained
		// generation prevents the stable resource from closing.
		var oomDone chan error
		if s.hostOOMKillerScope != nil {
			oomDone = make(chan error, 1)
			go func() {
				if workDone != nil {
					<-workDone
				}
				oomDone <- s.hostOOMKillerScope.Close()
			}()
		}
		go func() {
			c.shutdownDiagnosticPhase.Store(1) // preparation join
			c.access.Lock()
			driver := c.sourceDriver
			c.access.Unlock()
			if driver != nil {
				<-driver.done
			}
			if workDone != nil {
				<-workDone
			}
			c.access.Lock()
			c.pendingPersistence = nil
			resources := make([]*runtimeResource, 0, len(c.catalog))
			for _, resource := range c.catalog {
				resources = append(resources, resource)
			}
			initial := c.initialPrepared
			pending := c.pendingPrepared
			c.initialPrepared = nil
			c.initialSources = nil
			c.pendingPrepared = nil
			reservation := c.stableReservation
			c.stableReservation = nil
			c.access.Unlock()
			if c.reference != nil {
				c.reference.Stop()
			}
			c.shutdownDiagnosticPhase.Store(2) // candidate abort
			if initial != nil {
				initial.abort()
			}
			if pending != nil && pending != initial {
				pending.abort()
			}
			c.shutdownDiagnosticPhase.Store(3) // producer stop / owner seal
			for _, resource := range resources {
				if resource.stop != nil {
					resource.stop()
				}
				if resource.stopFinal != nil {
					resource.stopFinal()
				}
				resource.owner.Seal()
			}
			c.shutdownDiagnosticPhase.Store(4) // final logical-flow stop and physical close
			if s.connection != nil {
				s.connection.StopFinal()
			}
			// Stop accepting and drain TUN flows before waiting for graph leases.
			// Waiting for the stable owner first would create a TUN-flow cycle.
			c.shutdownDiagnosticPhase.Store(5) // ingress join
			ingressErr := c.closeIngress()
			for _, inbound := range runtimeTunParticipants(resources) {
				ingressErr = errors.Join(ingressErr, inbound.RuntimeShutdownPhysical(context.Background()))
			}
			for _, endpoint := range runtimeEndpointParticipants[interface{ RuntimeShutdownIngress() error }](resources) {
				ingressErr = errors.Join(ingressErr, closeRecovering(endpoint.RuntimeShutdownIngress))
			}
			c.shutdownDiagnosticPhase.Store(6) // reference observer join
			var referenceErr error
			if c.reference != nil {
				referenceErr = c.reference.WaitStopped(context.Background())
			}
			if referenceErr == nil {
				c.access.Lock()
				referenceReservation := c.referenceReservation
				c.referenceReservation = nil
				c.access.Unlock()
				if referenceReservation != nil {
					referenceReservation.Release()
				}
			}
			// Keep the stable logger and providers alive through OOM shutdown.
			var oomErr error
			if oomDone != nil {
				oomErr = <-oomDone
			}
			if ingressErr != nil || referenceErr != nil {
				// Keep the original stable reservation charged on uncertainty.
				c.access.Lock()
				c.stableReservation = reservation
				c.access.Unlock()
				c.shutdownError = errors.Join(ingressErr, referenceErr)
			} else {
				if reservation != nil {
					reservation.Release()
				}
				c.shutdownDiagnosticPhase.Store(7) // resource owner drain
				c.shutdownError = waitRuntimeResources(context.Background(), resources)
			}
			if oomErr != nil {
				c.shutdownError = errors.Join(c.shutdownError, oomErr)
			}
			c.shutdownDiagnosticPhase.Store(8) // actual shutdown worker returned
			close(c.shutdownDone)
		}()
	})
	select {
	case <-c.shutdownDone:
		return c.shutdownError
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (c *runtimeCoordinator) closeIngress() error {
	c.ingressCloseOnce.Do(func() {
		if c.ingressScope != nil {
			c.ingressCloseError = c.ingressScope.Close()
		}
	})
	return c.ingressCloseError
}

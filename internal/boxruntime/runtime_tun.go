package boxruntime

import (
	"context"
	"errors"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	protocolTun "github.com/sagernet/sing-box/protocol/tun"
)

func runtimeTunParticipants(resources []*runtimeResource) []*protocolTun.Inbound {
	var result []*protocolTun.Inbound
	for _, resource := range resources {
		for _, component := range resource.components {
			if value, ok := component.inbound.(*protocolTun.Inbound); ok {
				result = append(result, value)
			}
		}
	}
	return result
}

// Route-only handover shares the active graph and control-effect serialization
// with selector changes and graph publication. It creates no graph revision.
func (s *Box) UpdateAndroidTunRoutes(ownerID string, expected RuntimeIdentity, open func(bool) (int, error), attached func(int) error) (bool, error) {
	c := s.runtime
	if c == nil || ownerID == "" || open == nil {
		return false, errors.New("Android route update requires an active TUN")
	}
	if err := c.controlEffects.LockContext(c.ctx); err != nil {
		return false, err
	}
	defer c.controlEffects.Unlock()
	c.access.Lock()
	if c.stopped || expected.Incarnation == "" || expected.EffectiveDigest == "" || c.active != expected {
		c.access.Unlock()
		return false, adapter.ErrProbeGraphChanged
	}
	inbounds := runtimeTunParticipants(c.resources)
	c.access.Unlock()
	if len(inbounds) != 1 {
		return false, errors.New("Android route update requires a single published TUN")
	}
	return inbounds[0].UpdateAndroidTunRoutes(ownerID, open, attached)
}

func (s *Box) stageRuntimeTun(ctx context.Context, g *preparedRuntimeGraph, allowReconnect bool) error {
	current := make(map[*runtimeResource]bool, len(g.resources))
	for _, resource := range g.resources {
		current[resource] = true
	}
	s.runtime.access.Lock()
	old := append([]*runtimeResource(nil), s.runtime.resources...)
	beforeOptions := s.runtime.options
	captured := s.runtime.tunDependencies
	s.runtime.access.Unlock()
	var replaced []*runtimeResource
	for _, resource := range old {
		if !current[resource] {
			replaced = append(replaced, resource)
		}
	}
	previous, next := runtimeTunParticipants(replaced), runtimeTunParticipants(g.created)
	if len(previous) == 0 && len(next) == 0 {
		return nil
	}
	transaction := protocolTun.NewRuntimeSetTransaction(previous, next)
	if len(previous) != 0 {
		if g.clientImpactPolicy != RuntimeClientImpactPolicyExplicit || (!allowReconnect && !transaction.KeepsWindowsDevice()) {
			return errors.New("TUN physical replacement requires the stored explicit policy and accepted session-reset impact")
		}
		if problems := runtimeClientTunDependencyProblems(s.runtime.ctx, beforeOptions, g.options, captured, uint32(g.clientImpactPolicy)); len(problems) != 0 {
			return errors.New(problems[0].Message)
		}
		// A route change can send traffic outside the TUN before publication.
		// Catch a busy mixed port while the old policy and listeners are intact.
		if g.listenerTransaction != nil {
			if err := g.listenerTransaction.PrebindTCP(ctx); err != nil {
				return runtimeListenerPreparationError(err)
			}
		}
	}
	g.tunTransaction = transaction
	return g.tunTransaction.Stage(ctx)
}

func (g *preparedRuntimeGraph) restoreRuntimeTun() {
	if g.tunTransaction == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), C.StopTimeout)
	defer cancel()
	g.tunRestorationError = g.tunTransaction.Compensate(ctx)
}

// Rule sets are captured only while constructing a physical resource. Packet
// admission still goes through the stable graph gateway, never a pinned router.
type runtimeInboundRouter struct {
	adapter.Router
	rules map[string]adapter.RuleSet
}

func (r *runtimeInboundRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	value, ok := r.rules[tag]
	return value, ok
}

func (s *Box) recordRuntimeTunRestoration(record *runtimePlanRecord, g *preparedRuntimeGraph) {
	if g == nil || g.tunTransaction == nil {
		return
	}
	s.runtime.access.Lock()
	defer s.runtime.access.Unlock()
	if g.tunRestorationError != nil {
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "TUN_RESTORATION_INCOMPLETE", Path: "inbounds", Message: "candidate unpublished; previous TUN physical state could not be confirmed restored"})
	} else if g.tunTransaction.ReclassificationError() != nil {
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "TUN_FLOW_CLEANUP_INCOMPLETE", Path: "inbounds", Message: "previous TUN policy restored; cleanup of reclassified flows remains unconfirmed"})
	}
	record.operation.tunSessionReset = g.tunTransaction.SessionResetStatus()
}

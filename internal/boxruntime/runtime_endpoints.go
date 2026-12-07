package boxruntime

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	protocolWG "github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common"
)

// The transaction owns new children and records each previous physical owner
// it suspends. Retained resources stay with the current graph.
type runtimeEndpointTransaction struct {
	clients     runtimeClientEndpointTransaction
	tailscale   *runtimeTailscaleEndpointTransaction
	next        []*protocolWG.Endpoint
	reserved    []*protocolWG.Endpoint
	suspended   []*protocolWG.Endpoint
	restoreErr  error
	publication *protocolWG.RuntimeEndpointPublication
	published   bool
}

type runtimeEndpointRestartRequiredError struct{ detail RuntimePlanError }

func (e *runtimeEndpointRestartRequiredError) Error() string { return e.detail.Message }

func (e *runtimeEndpointRestartRequiredError) RuntimePlanError() RuntimePlanError { return e.detail }

func runtimeEndpointRestart(tag, message string) error {
	return &runtimeEndpointRestartRequiredError{RuntimePlanError{Code: "RESTART_REQUIRED", Path: "endpoints." + tag, Message: message}}
}

func runtimeWireGuardParticipants(resources []*runtimeResource) []*protocolWG.Endpoint {
	var result []*protocolWG.Endpoint
	seen := make(map[*protocolWG.Endpoint]bool)
	for _, resource := range resources {
		for _, component := range resource.components {
			if value, ok := component.endpoint.(*protocolWG.Endpoint); ok && !seen[value] {
				seen[value] = true
				result = append(result, value)
			}
		}
	}
	return result
}

// Call after logical construction and before graph sealing. Even on failure,
// retain the returned transaction and candidate owners until cleanup joins.
func (s *Box) stageRuntimeEndpoints(ctx context.Context, g *preparedRuntimeGraph) (*runtimeEndpointTransaction, error) {
	// Later graphs borrow these components, so they must carry the start
	// failure placeholders; selector intents are already applied here.
	for _, resource := range g.created {
		for _, component := range resource.components {
			if component.outbound == nil {
				continue
			}
			if current, loaded := g.outboundManager.Outbound(component.outbound.Tag()); loaded && current != component.outbound {
				g.view.referenceResources[current] = resource.id
				component.outbound = current
			}
		}
	}
	if err := g.outboundManager.SelectedFailure(common.PtrValueOrDefault(g.options.Route).Rules, s.runtime.clashMode.Mode()); err != nil {
		return nil, err
	}
	t := &runtimeEndpointTransaction{next: runtimeWireGuardParticipants(g.created), clients: runtimeClientEndpointTransaction{next: runtimeClientEndpointParticipants(g.created)}}
	if !g.initial && len(t.clients.next) != 0 {
		devices := runtimeClientSystemDevices(g.options.Endpoints)
		for _, endpoint := range t.clients.next {
			if devices[endpoint.Tag()] {
				return t, runtimeEndpointRestart(endpoint.Tag(), "system endpoint devices require restart")
			}
		}
	}
	s.runtime.access.Lock()
	s.runtime.pruneRuntimeCatalogLocked()
	current := append([]*runtimeResource(nil), s.runtime.resources...)
	currentOptions := s.runtime.options.Endpoints
	created := make(map[*runtimeResource]bool, len(g.created))
	for _, resource := range g.created {
		created[resource] = true
	}
	var retained []*runtimeResource
	for _, resource := range s.runtime.catalog {
		if !created[resource] && resource.networkReady {
			retained = append(retained, resource)
		}
	}
	s.runtime.access.Unlock()
	replaced := make(map[string]bool, len(t.clients.next)+len(t.next))
	for _, endpoint := range t.clients.next {
		replaced["endpoint:"+endpoint.Tag()] = true
	}
	for _, endpoint := range t.next {
		replaced["endpoint:"+endpoint.Tag()] = true
	}
	if !g.initial {
		var err error
		t.clients.openvpn, err = planRuntimeOpenVPNSystemHandoffs(g.clientImpactPolicy, currentOptions, g.options.Endpoints, replaced, current)
		if err != nil {
			return t, err
		}
	}
	if !g.initial && len(t.clients.next) != 0 {
		t.clients.handoffs = runtimeOpenConnectHandoffs(g.clientImpactPolicy, g.options, replaced, current, retained)
		if problems := runtimeNodeReplacementProblems(g.options, replaced, current, t.clients.handoffs); len(problems) > 0 {
			return t, &runtimeEndpointRestartRequiredError{detail: problems[0]}
		}
	}
	previous, err := runtimeWireGuardDeviceHandoffs(g.clientImpactPolicy, g.options.Endpoints, replaced, current, retained, g.initial)
	if err != nil {
		return t, err
	}
	for _, value := range t.next {
		if err := value.RuntimeValidate(); err != nil {
			return t, err
		}
	}
	for _, value := range previous {
		if err := ctx.Err(); err != nil {
			return t, err
		}
		t.suspended = append(t.suspended, value)
		if err := value.RuntimeSuspendPhysical(ctx); err != nil {
			return t, err
		}
	}
	for _, value := range t.next {
		if err := ctx.Err(); err != nil {
			return t, err
		}
		// Record before entering the original reservation method, including a panic.
		t.reserved = append(t.reserved, value)
		if err := value.RuntimeReservePhysical(ctx); err != nil {
			return t, err
		}
	}
	for _, value := range t.next {
		if err := value.RuntimeStagePhysical(ctx); err != nil {
			return t, err
		}
	}
	if err := t.clients.stage(ctx); err != nil {
		return t, err
	}
	t.tailscale, err = s.stageRuntimeTailscaleEndpoints(ctx, g, current, retained)
	if err != nil {
		return t, err
	}
	return t, nil
}

func (t *runtimeEndpointTransaction) PreparePublication() error {
	if t == nil {
		return nil
	}
	publication, err := protocolWG.PrepareRuntimeEndpointPublication(t.next)
	if err != nil {
		return err
	}
	t.publication = publication
	if err = t.clients.preparePublication(); err != nil {
		return err
	}
	return t.tailscale.preparePublication()
}

// Publish is called only after PreparePublication succeeds and inside the
// existing graph commit critical section. It performs RAM stores only.
func (t *runtimeEndpointTransaction) Publish() {
	if t == nil {
		return
	}
	t.publication.Publish()
	for _, publish := range t.clients.publish {
		publish()
	}
	t.tailscale.publish()
	t.published = true
}

func (t *runtimeEndpointTransaction) Compensate(ctx context.Context) error {
	if t == nil || t.published {
		return nil
	}
	var result error
	result = errors.Join(result, t.tailscale.compensate())
	result = errors.Join(result, t.clients.compensate(ctx))
	t.restoreErr = t.clients.restoreErr
	// Terminal close joins an outstanding Stage operation, including a caller
	// timeout. It cannot report completion merely because ctx was cancelled.
	var wireGuardCloseErr error
	for _, value := range slices.Backward(t.next) {
		wireGuardCloseErr = errors.Join(wireGuardCloseErr, value.RuntimeCloseAndWait())
	}
	for _, value := range slices.Backward(t.reserved) {
		wireGuardCloseErr = errors.Join(wireGuardCloseErr, value.RuntimeReleasePhysicalReservation(ctx))
	}
	if len(t.suspended) != 0 {
		if wireGuardCloseErr != nil {
			t.restoreErr = errors.Join(t.restoreErr, wireGuardCloseErr)
		} else {
			for _, previous := range t.suspended {
				t.restoreErr = errors.Join(t.restoreErr, previous.RuntimeRestorePhysical(ctx))
			}
		}
	}
	result = errors.Join(result, wireGuardCloseErr, t.restoreErr)
	if result != nil {
		return tls.NewRuntimeCleanupError(result)
	}
	return nil
}

// preflightRuntimeEndpoints performs no native operations. A concurrent
// construction has no immutable endpoint census yet, so only published owners
// enter the census. Stage repeats all physical collision checks.
func (s *Box) preflightRuntimeEndpoints(policy RuntimeClientImpactPolicyVersion, options option.Options, replacementNames runtimeReplacementLookup) ([]RuntimeImpact, error) {
	if err := s.preflightRuntimeTailscaleEndpoints(options, replacementNames); err != nil {
		return nil, err
	}
	hasWireGuard, needsPortCensus := false, false
	for _, input := range options.Endpoints {
		if input.Type == C.TypeWireGuard {
			hasWireGuard = true
			if value, ok := input.Options.(*option.WireGuardEndpointOptions); ok && value.ListenPort != 0 {
				needsPortCensus = true
			}
		}
	}
	c := s.runtime
	c.access.Lock()
	c.pruneRuntimeCatalogLocked()
	current := append([]*runtimeResource(nil), c.resources...)
	currentOptions := c.options.Endpoints
	var retained []*runtimeResource
	for _, resource := range c.catalog {
		if !needsPortCensus {
			break
		}
		if !resource.networkReady {
			continue
		}
		retained = append(retained, resource)
	}
	c.access.Unlock()
	prior := runtimeWireGuardParticipants(current)
	oldDevices := runtimeClientSystemDevices(currentOptions)
	newDevices := runtimeClientSystemDevices(options.Endpoints)
	if !hasWireGuard && len(prior)+len(oldDevices)+len(newDevices) == 0 &&
		len(runtimeOpenVPNClientOptions(currentOptions))+len(runtimeOpenVPNClientOptions(options.Endpoints)) == 0 {
		return nil, nil
	}
	replace, err := replacementNames(current)
	if err != nil {
		return nil, err
	}
	for _, tag := range slices.Sorted(maps.Keys(oldDevices)) {
		if !newDevices[tag] || replace["endpoint:"+tag] {
			return nil, runtimeEndpointRestart(tag, "changing or removing a system endpoint device requires restart")
		}
	}
	for _, tag := range slices.Sorted(maps.Keys(newDevices)) {
		if !oldDevices[tag] {
			return nil, runtimeEndpointRestart(tag, "system endpoint devices require restart")
		}
	}
	openVPN, err := planRuntimeOpenVPNSystemHandoffs(policy, currentOptions, options.Endpoints, replace, current)
	if err != nil {
		return nil, err
	}
	handoffs, err := runtimeWireGuardDeviceHandoffs(policy, options.Endpoints, replace, current, retained, false)
	if err != nil {
		return nil, err
	}
	var impacts []RuntimeImpact
	for _, previous := range handoffs {
		impacts = append(impacts, RuntimeImpact{
			Path: "endpoints." + previous.Tag() + ".system", UpdateClass: "AFFECTED_RECONNECT",
			Reason: "replacing the WireGuard device reconnects this endpoint", ReconnectRequired: true,
			AffectedSessionClasses: []string{"connections using the changed VPN endpoint"},
		})
	}
	for _, previous := range openVPN.previous {
		impacts = append(impacts, RuntimeImpact{
			Path:                   "endpoints." + previous.Tag() + ".system",
			UpdateClass:            "AFFECTED_RECONNECT",
			Reason:                 "replacing the OpenVPN device reconnects this endpoint",
			ReconnectRequired:      true,
			AffectedSessionClasses: []string{"connections using the changed VPN endpoint"},
		})
	}
	return impacts, nil
}

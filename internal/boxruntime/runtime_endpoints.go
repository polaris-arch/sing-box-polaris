package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	protocolWG "github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common"
)

// This transaction owns newly constructed children. Native VPN devices with
// startup-only ownership stay with their original graph owner between edits.
type runtimeEndpointTransaction struct {
	clients     runtimeClientEndpointTransaction
	tailscale   *runtimeTailscaleEndpointTransaction
	next        []*protocolWG.Endpoint
	reserved    []*protocolWG.Endpoint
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
	if !g.initial && len(t.clients.next) != 0 {
		replaced := make(map[string]bool, len(t.clients.next))
		for _, endpoint := range t.clients.next {
			replaced["endpoint:"+endpoint.Tag()] = true
		}
		t.clients.handoffs = runtimeOpenConnectHandoffs(g.clientImpactPolicy, g.options, replaced, current, retained)
		if problems := runtimeNodeReplacementProblems(g.options, replaced, current, t.clients.handoffs); len(problems) > 0 {
			return t, &runtimeEndpointRestartRequiredError{detail: problems[0]}
		}
	}
	old := runtimeWireGuardParticipants(current)
	byTag := make(map[string]*protocolWG.Endpoint, len(old))
	for _, value := range old {
		byTag[value.Tag()] = value
	}
	// Check the entire collision set before opening any socket. A fixed port can
	// collide with a draining owner, even when that owner is absent from g.resources.
	ports := make(map[uint16]bool)
	for _, value := range runtimeWireGuardParticipants(retained) {
		_, _, port := value.RuntimePhysicalIdentity()
		if port != 0 {
			ports[port] = true
		}
	}
	for _, value := range t.next {
		if err := value.RuntimeValidate(); err != nil {
			return t, err
		}
		system, name, port := value.RuntimePhysicalIdentity()
		if system && !g.initial {
			return t, runtimeEndpointRestart(value.Tag(), "system WireGuard devices require restart")
		}
		if prior := byTag[value.Tag()]; prior != nil {
			previousSystem, previousName, _ := prior.RuntimePhysicalIdentity()
			if previousSystem || name != previousName {
				return t, runtimeEndpointRestart(value.Tag(), "WireGuard device identity changes require restart")
			}
		}
		if port != 0 {
			if ports[port] {
				return t, runtimeEndpointRestart(value.Tag(), "WireGuard fixed listen-port overlap requires restart")
			}
			ports[port] = true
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
	var err error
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
	// Terminal close joins an outstanding Stage operation, including a caller
	// timeout. It cannot report completion merely because ctx was cancelled.
	for _, value := range slices.Backward(t.next) {
		result = errors.Join(result, value.RuntimeCloseAndWait())
	}
	for _, value := range slices.Backward(t.reserved) {
		result = errors.Join(result, value.RuntimeReleasePhysicalReservation(ctx))
	}
	if result != nil {
		return tls.NewRuntimeCleanupError(result)
	}
	return nil
}

// preflightRuntimeEndpoints performs no native operations. A concurrent
// construction has no immutable endpoint census yet, so only published owners
// enter the census. Stage repeats all physical collision checks.
func (s *Box) preflightRuntimeEndpoints(options option.Options, replacementNames runtimeReplacementLookup) error {
	if err := s.preflightRuntimeTailscaleEndpoints(options, replacementNames); err != nil {
		return err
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
	if !hasWireGuard && len(prior)+len(oldDevices)+len(newDevices) == 0 {
		return nil
	}
	replace, err := replacementNames(current)
	if err != nil {
		return err
	}
	for _, tag := range slices.Sorted(maps.Keys(oldDevices)) {
		if !newDevices[tag] || replace["endpoint:"+tag] {
			return runtimeEndpointRestart(tag, "changing or removing a system endpoint device requires restart")
		}
	}
	for _, tag := range slices.Sorted(maps.Keys(newDevices)) {
		if !oldDevices[tag] {
			return runtimeEndpointRestart(tag, "system endpoint devices require restart")
		}
	}
	priorByTag := make(map[string]*protocolWG.Endpoint, len(prior))
	for _, value := range prior {
		priorByTag[value.Tag()] = value
	}
	ports := make(map[uint16]bool)
	for _, value := range runtimeWireGuardParticipants(retained) {
		_, _, port := value.RuntimePhysicalIdentity()
		if port != 0 {
			ports[port] = true
		}
	}
	for index, input := range options.Endpoints {
		if input.Type != C.TypeWireGuard {
			continue
		}
		tag := input.Tag
		if tag == "" {
			tag = fmt.Sprint(index)
		}
		value, ok := input.Options.(*option.WireGuardEndpointOptions)
		if !ok {
			return errors.New("invalid WireGuard endpoint options")
		}
		previous := priorByTag[tag]
		delete(priorByTag, tag)
		if !replace["endpoint:"+tag] {
			continue
		}
		if value.System {
			return runtimeEndpointRestart(tag, "system WireGuard devices require restart")
		}
		if previous != nil {
			system, name, _ := previous.RuntimePhysicalIdentity()
			if system || name != value.Name {
				return runtimeEndpointRestart(tag, "WireGuard device identity changes require restart")
			}
		}
		if value.ListenPort != 0 {
			if ports[value.ListenPort] {
				return runtimeEndpointRestart(tag, "WireGuard fixed listen-port overlap requires restart")
			}
			ports[value.ListenPort] = true
		}
	}
	for _, previous := range prior {
		if priorByTag[previous.Tag()] == nil {
			continue
		}
		if system, _, _ := previous.RuntimePhysicalIdentity(); system {
			return runtimeEndpointRestart(previous.Tag(), "removing a system WireGuard device requires restart")
		}
	}
	return nil
}

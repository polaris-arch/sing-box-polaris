package boxruntime

import (
	"context"
	"errors"
	"runtime"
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
	suspended   []runtimeWireGuardHandoff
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
	return runtimeEndpointParticipants[*protocolWG.Endpoint](resources)
}

func runtimeEndpointParticipants[T comparable](resources []*runtimeResource) []T {
	var result []T
	seen := make(map[T]bool)
	for _, resource := range resources {
		for _, component := range resource.components {
			if value, ok := component.endpoint.(T); ok && !seen[value] {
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
		t.clients.system, err = planRuntimeSystemHandoffs(runtime.GOOS, g.clientImpactPolicy, currentOptions, g.options.Endpoints, replaced, current)
		if err != nil {
			return t, err
		}
	}
	if !g.initial && len(t.clients.next) != 0 {
		t.clients.handoffs = runtimeOpenConnectHandoffs(g.clientImpactPolicy, g.options, replaced, current, retained)
		if problems := runtimeNodeReplacementProblems(g.options, replaced, current, t.clients.handoffs, nil); len(problems) > 0 {
			return t, &runtimeEndpointRestartRequiredError{detail: problems[0]}
		}
	}
	previous, err := runtimeWireGuardDeviceHandoffs(g.clientImpactPolicy, g.options.Endpoints, replaced, current, retained, g.initial)
	if err != nil {
		return t, err
	}
	if err := t.stageDevices(ctx, previous); err != nil {
		return t, err
	}
	t.tailscale, err = s.stageRuntimeTailscaleEndpoints(ctx, g, current, retained)
	if err != nil {
		return t, err
	}
	return t, nil
}

func (t *runtimeEndpointTransaction) stageDevices(ctx context.Context, previous []runtimeWireGuardHandoff) error {
	// Validate every participant before any candidate is allowed to bind.
	for _, value := range t.next {
		if err := value.RuntimeValidate(); err != nil {
			return err
		}
	}
	if err := t.clients.validate(); err != nil {
		return err
	}
	if err := t.clients.suspendSystem(ctx, t.clients.system.beforeWireGuard); err != nil {
		return err
	}
	for _, handoff := range previous {
		if err := ctx.Err(); err != nil {
			return err
		}
		value := handoff.endpoint
		t.suspended = append(t.suspended, handoff)
		if err := value.RuntimeSuspendPhysical(ctx); err != nil {
			return err
		}
	}
	for _, value := range t.next {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := value.RuntimeStagePhysical(ctx); err != nil {
			return err
		}
	}
	return t.clients.stage(ctx)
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
	var closeFailed runtimeEndpointCleanupFailures
	// Both candidate families release their devices before either previous
	// family restores one. The same fixed name can move between them.
	result = errors.Join(result, closeRuntimeEndpointCandidates(t.clients.next, &closeFailed))
	result = errors.Join(result, closeRuntimeEndpointCandidates(t.next, &closeFailed))
	result = errors.Join(result, t.clients.restorePrevious(ctx, closeFailed))
	t.restoreErr = t.clients.restoreErr
	for _, previous := range slices.Backward(t.suspended) {
		if conflict := closeFailed.conflict(previous.candidates, previous.deviceName); conflict != nil {
			t.restoreErr = errors.Join(t.restoreErr, conflict)
		} else {
			t.restoreErr = errors.Join(t.restoreErr, previous.endpoint.RuntimeRestorePhysical(ctx))
		}
	}
	result = errors.Join(result, t.restoreErr)
	if result != nil {
		return tls.NewRuntimeCleanupError(result)
	}
	return nil
}

type runtimeEndpointCleanupFailure struct {
	tag        string
	deviceName string
	err        error
}

type runtimeEndpointCleanupFailures []runtimeEndpointCleanupFailure

func (f runtimeEndpointCleanupFailures) conflict(tags []string, deviceName string) error {
	var err error
	for _, failure := range f {
		if slices.Contains(tags, failure.tag) || runtimeSameSystemDeviceName(runtime.GOOS, deviceName, failure.deviceName) {
			err = errors.Join(err, failure.err)
		}
	}
	return err
}

// Terminal close joins an outstanding Stage even if its caller was cancelled.
func closeRuntimeEndpointCandidates[T interface {
	Tag() string
	RuntimeCloseAndWait() error
	RuntimeSystemDeviceName() string
}](candidates []T, closeFailed *runtimeEndpointCleanupFailures) error {
	var result error
	for _, value := range slices.Backward(candidates) {
		if err := value.RuntimeCloseAndWait(); err != nil {
			// Close joins Stage, so even an automatically assigned name is
			// settled before we decide which previous owner can reopen.
			*closeFailed = append(*closeFailed, runtimeEndpointCleanupFailure{value.Tag(), value.RuntimeSystemDeviceName(), err})
			result = errors.Join(result, err)
		}
	}
	return result
}

// preflightRuntimeEndpoints performs no native operations. A concurrent
// construction has no immutable endpoint census yet, so only published owners
// enter the census. Stage repeats all physical collision checks.
func (s *Box) preflightRuntimeEndpoints(policy RuntimeClientImpactPolicyVersion, options option.Options, replace map[string]bool) ([]RuntimeImpact, error) {
	if err := s.preflightRuntimeTailscaleEndpoints(options, replace); err != nil {
		return nil, err
	}
	hasWireGuard := false
	for _, input := range options.Endpoints {
		if input.Type == C.TypeWireGuard {
			hasWireGuard = true
			break
		}
	}
	c := s.runtime
	c.access.Lock()
	c.pruneRuntimeCatalogLocked()
	current := append([]*runtimeResource(nil), c.resources...)
	currentOptions := c.options.Endpoints
	var retained []*runtimeResource
	for _, resource := range c.catalog {
		if !hasWireGuard {
			break
		}
		if !resource.networkReady {
			continue
		}
		retained = append(retained, resource)
	}
	c.access.Unlock()
	prior := runtimeWireGuardParticipants(current)
	if !hasWireGuard && len(prior) == 0 &&
		len(runtimeSystemHandoffOptions(currentOptions))+len(runtimeSystemHandoffOptions(options.Endpoints)) == 0 {
		return nil, nil
	}
	system, err := planRuntimeSystemHandoffs(runtime.GOOS, policy, currentOptions, options.Endpoints, replace, current)
	if err != nil {
		return nil, err
	}
	handoffs, err := runtimeWireGuardDeviceHandoffs(policy, options.Endpoints, replace, current, retained, false)
	if err != nil {
		return nil, err
	}
	var impacts []RuntimeImpact
	for _, previous := range handoffs {
		path := "endpoints." + previous.endpoint.Tag() + ".system"
		reason := "replacing the WireGuard device reconnects this endpoint"
		if previous.sharedPeer || !previous.system {
			path = "endpoints." + previous.endpoint.Tag()
			reason = "the previous WireGuard device stops before its replacement reuses the listen port"
			if previous.sharedPeer {
				reason = "the previous WireGuard device stops before its replacement uses the same peer"
			}
		}
		impacts = append(impacts, RuntimeImpact{
			Path: path, UpdateClass: "AFFECTED_RECONNECT",
			Reason: reason, ReconnectRequired: true,
			AffectedSessionClasses: []string{"connections using the changed VPN endpoint"},
		})
	}
	for _, previous := range system.previous {
		impacts = append(impacts, RuntimeImpact{
			Path:                   "endpoints." + previous.Tag() + ".system",
			UpdateClass:            "AFFECTED_RECONNECT",
			Reason:                 "replacing the system device reconnects this endpoint",
			ReconnectRequired:      true,
			AffectedSessionClasses: []string{"connections using the changed VPN endpoint"},
		})
	}
	return impacts, nil
}

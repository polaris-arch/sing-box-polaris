package daemon

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"unicode/utf8"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

type (
	runtimeActorKey           struct{}
	poolProbeAuthorizationKey struct{}
)

// ContextWithRuntimeActor is used after server authentication. No request field
// or credential-derived hash supplies this scope.
func ContextWithRuntimeActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, runtimeActorKey{}, actor)
}

// ContextWithPoolProbeAuthorization is for management ingress that has checked
// its credential. A trusted-local actor alone cannot mint a probe ticket.
func ContextWithPoolProbeAuthorization(ctx context.Context) context.Context {
	return context.WithValue(ctx, poolProbeAuthorizationKey{}, true)
}

func runtimeActor(ctx context.Context) (string, error) {
	actor, ok := ctx.Value(runtimeActorKey{}).(string)
	if !ok || actor == "" {
		return "", status.Error(codes.Unauthenticated, "runtime actor scope missing")
	}
	return actor, nil
}

func (s *StartedService) runtimeInstance() (*box.Box, error) {
	s.serviceAccess.RLock()
	instance := s.instance
	s.serviceAccess.RUnlock()
	if instance == nil || instance.instance == nil {
		return nil, status.Error(codes.Unavailable, "runtime unavailable")
	}
	return instance.instance, nil
}

func runtimeIdentity(value box.RuntimeIdentity) *RuntimeIdentity {
	return &RuntimeIdentity{Incarnation: value.Incarnation, AppliedRevision: value.Revision, EffectiveDigest: value.EffectiveDigest}
}

func runtimeExpected(value *RuntimeIdentity, control uint64) (box.RuntimeIdentity, error) {
	if value == nil || value.Incarnation == "" || value.AppliedRevision == 0 || value.EffectiveDigest == "" {
		return box.RuntimeIdentity{}, status.Error(codes.InvalidArgument, "runtime identity required")
	}
	return box.RuntimeIdentity{Incarnation: value.Incarnation, Revision: value.AppliedRevision, EffectiveDigest: value.EffectiveDigest, ControlRevision: control}, nil
}

func runtimeErrors(values []box.RuntimePlanError) []*RuntimePlanError {
	result := make([]*RuntimePlanError, 0, len(values))
	for _, value := range values {
		result = append(result, &RuntimePlanError{Code: value.Code, EffectivePath: value.Path, DependencyPath: append([]string(nil), value.DependencyPath...), Message: value.Message})
	}
	return result
}

func runtimeImpacts(values []box.RuntimeImpact) []*RuntimeImpact {
	result := make([]*RuntimeImpact, 0, len(values))
	for _, value := range values {
		result = append(result, &RuntimeImpact{ResourceId: value.ResourceID, EffectivePath: value.Path, UpdateClass: RuntimeUpdateClass(RuntimeUpdateClass_value[value.UpdateClass]), Reason: value.Reason, AffectedSessionClasses: append([]string(nil), value.AffectedSessionClasses...), ReconnectRequired: value.ReconnectRequired})
	}
	return result
}

func runtimeOperation(value box.RuntimeConfigOperation) *RuntimeConfigOperation {
	return &RuntimeConfigOperation{PersistenceMode: value.PersistenceMode, OwnerReloadAcknowledged: value.OwnerReloadAcknowledged, DesiredStateDigest: value.DesiredStateDigest, DesiredStateRevision: value.DesiredStateRevision, ContractVersion: value.ContractVersion, TransactionId: value.TransactionID, State: RuntimeOperationState(RuntimeOperationState_value[value.State]), Before: runtimeIdentity(value.Before), Active: runtimeIdentity(value.Active), CandidateDigest: value.CandidateDigest, ImpactDigest: value.ImpactDigest, Impacts: runtimeImpacts(value.Impacts), Errors: runtimeErrors(value.Errors), Durable: value.Durable, RetirementState: value.RetirementState, ControlRevision: value.Active.ControlRevision}
}

func (s *StartedService) SetTailscaleScopedExit(ctx context.Context, request *SetTailscaleScopedExitRequest) (*emptypb.Empty, error) {
	if _, err := runtimeActor(ctx); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return nil, status.Error(codes.Unimplemented, "scoped exit routing requires Linux or macOS")
	}
	s.tailscaleScopedExitAccess.Lock()
	defer s.tailscaleScopedExitAccess.Unlock()
	instance, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = instance.runtimeOperationContext(ctx)
	type scopedExit interface {
		SetScopedExitRoute(context.Context, bool, bool) error
		ScopedExitRouteRetirement(context.Context) (<-chan struct{}, func() error, error)
	}
	tag := request.GetEndpointTag()
	var selected scopedExit
	var selectedDone <-chan struct{}
	var selectedResult func() error
	if tag != "" {
		endpoint, err := resolveTailscaleEndpoint(instance, tag)
		if err != nil {
			return nil, err
		}
		var supported bool
		selected, supported = endpoint.(scopedExit)
		if !supported {
			if runtime.GOOS == "darwin" {
				return nil, status.Error(codes.FailedPrecondition, "selected endpoint cannot own a scoped Tailscale exit")
			}
			return nil, status.Error(codes.Unimplemented, "scoped Tailscale exit unavailable")
		}
		selectedDone, selectedResult, err = selected.ScopedExitRouteRetirement(ctx)
		if err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "set scoped Tailscale exit: %v", err)
		}
	}
	if previousDone := s.tailscaleScopedExitDone; previousDone != nil && previousDone != selectedDone {
		cleared := false
		// A renamed logical endpoint can still own the same physical route.
		for _, endpoint := range instance.endpointManager.Endpoints() {
			owner, ok := endpoint.(scopedExit)
			if !ok || endpoint.Type() != C.TypeTailscale {
				continue
			}
			ownerDone, _, err := owner.ScopedExitRouteRetirement(ctx)
			if err != nil || ownerDone != previousDone {
				continue
			}
			if err := owner.SetScopedExitRoute(ctx, false, false); err != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "clear scoped Tailscale exit: %v", err)
			}
			cleared = true
			break
		}
		if !cleared {
			// A retired graph may still route admitted flows through this
			// owner. Its native cleanup runs when those flows release it.
			select {
			case <-previousDone:
				if err := s.tailscaleScopedExitResult(); err != nil {
					return nil, status.Errorf(codes.FailedPrecondition, "retire scoped Tailscale exit: %v", err)
				}
			default:
				return nil, status.Error(codes.Unavailable, "previous scoped Tailscale exit is still retiring")
			}
		}
		s.tailscaleScopedExitDone = nil
		s.tailscaleScopedExitResult = nil
	}
	if selected != nil {
		// A failed install can leave cleanup custody with this physical writer.
		s.tailscaleScopedExitDone = selectedDone
		s.tailscaleScopedExitResult = selectedResult
		if err := selected.SetScopedExitRoute(ctx, true, request.GetIpv6()); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "set scoped Tailscale exit: %v", err)
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) GetRuntimeCapabilities(ctx context.Context, _ *emptypb.Empty) (*RuntimeCapabilities, error) {
	if _, err := runtimeActor(ctx); err != nil {
		return nil, err
	}
	instance, err := s.runtimeInstance()
	if err != nil {
		return nil, err
	}
	capability := instance.RuntimeCapabilities()
	document, err := boxtls.FingerprintCapabilitiesJSON()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "running Core TLS capabilities unavailable")
	}
	result := &RuntimeCapabilities{ContractVersion: capability.ContractVersion, ConnectedHotEnabled: capability.Enabled, ImplementationManifestDigest: capability.ImplementationManifestDigest, Active: runtimeIdentity(capability.Identity), ReceiptRetentionSeconds: 300, MaxReceipts: 256, FullEffectiveSchemaSupported: capability.FullConfiguration, ControlRevision: capability.Identity.ControlRevision}
	result.TlsFingerprintCapabilitiesJson = document
	result.TailscaleHotFeatures = append([]string(nil), capability.TailscaleHotFeatures...)
	if capability.Enabled && capability.Identity.Revision != 0 {
		result.ExitIpProbeVersion = box.RuntimeExitIPProbeVersion
		if ctx.Value(poolProbeAuthorizationKey{}) == true {
			result.PoolProbeTicketVersion = urltest.PoolProbeTicketVersion
		}
	}
	for _, version := range capability.SupportedClientImpactPolicyVersions {
		result.SupportedClientImpactPolicyVersions = append(result.SupportedClientImpactPolicyVersions, uint32(version))
	}
	for _, field := range capability.Fields {
		result.Fields = append(result.Fields, &RuntimeFieldCapability{EffectivePath: field.Path, Variant: field.Variant, PlatformBuild: field.PlatformBuild, UpdateClass: RuntimeUpdateClass(RuntimeUpdateClass_value[field.UpdateClass]), AdapterVersion: field.AdapterVersion, Conditions: append([]string(nil), field.Conditions...)})
	}
	return result, nil
}

func (s *StartedService) AuthorizePoolProbe(ctx context.Context, request *AuthorizePoolProbeRequest) (*AuthorizePoolProbeResponse, error) {
	if _, err := runtimeActor(ctx); err != nil {
		return nil, err
	}
	if ctx.Value(poolProbeAuthorizationKey{}) != true {
		return nil, status.Error(codes.PermissionDenied, "authenticated pool probe management required")
	}
	if request == nil || len(request.Graph) > 85 || len(request.MemberTag) == 0 ||
		len(request.MemberTag) > urltest.PoolProbeMemberMaxBytes || !utf8.ValidString(request.MemberTag) {
		return nil, status.Error(codes.InvalidArgument, "invalid pool probe request")
	}
	graph, ok := adapter.ParseRuntimeRevisionToken(request.Graph)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid pool probe graph")
	}
	authority, ok := urltest.NormalizePoolProbeAuthority(request.ConnectAuthority)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid pool probe authority")
	}
	instance, err := s.runtimeInstance()
	if err != nil {
		return nil, err
	}
	lease, changed, connected, err := instance.AcquireRuntimeAPI()
	if !connected {
		return nil, status.Error(codes.Unimplemented, "runtime pool probing unavailable")
	}
	if err != nil || lease == nil {
		return nil, status.Error(codes.Unavailable, "runtime pool graph unavailable")
	}
	defer lease.Release()
	view := lease.View()
	if view.Identity() != graph {
		return nil, status.Error(codes.FailedPrecondition, "pool probe graph changed")
	}
	eligible, err := poolProbeMemberEligible(view, request.Slot, request.MemberTag, authority)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	select {
	case <-changed:
		return nil, status.Error(codes.FailedPrecondition, "pool probe graph changed")
	default:
	}
	if !eligible {
		_ = grpc.SetTrailer(ctx, metadata.Pairs("x-polaris-pool-probe", "legacy-member"))
		return nil, status.Error(codes.Unimplemented, "pool probe member not supported")
	}
	ticket, ok := urltest.IssuePoolProbeTicket(request.Graph, request.Slot, request.MemberTag, authority, request.Background)
	if !ok {
		return nil, status.Error(codes.InvalidArgument, "invalid pool probe request")
	}
	return &AuthorizePoolProbeResponse{Ticket: ticket}, nil
}

func poolProbeMemberEligible(view adapter.RuntimeView, slot uint32, memberTag, authority string) (bool, error) {
	pool, ok := view.(interface{ InboundManager() adapter.InboundManager })
	if !ok {
		return false, status.Error(codes.Unimplemented, "runtime pool probing unavailable")
	}
	index := strconv.FormatUint(uint64(slot), 10)
	inbound, _ := pool.InboundManager().Get("probe-in-" + index)
	if probe, ok := inbound.(interface{ PoolProbeEnabled() bool }); !ok || !probe.PoolProbeEnabled() {
		return false, status.Error(codes.FailedPrecondition, "pool probe inbound unavailable")
	}
	outbound, _ := view.OutboundManager().Outbound("probe-selector-" + index)
	selector, ok := outbound.(interface {
		PoolProbeMember(string) (adapter.Outbound, bool)
	})
	if !ok {
		return false, status.Error(codes.FailedPrecondition, "pool probe selector unavailable")
	}
	member, ok := selector.PoolProbeMember(memberTag)
	if !ok || member.Tag() != memberTag {
		return false, status.Error(codes.FailedPrecondition, "pool probe member unavailable")
	}
	if !slices.Contains(member.Network(), N.NetworkTCP) {
		return false, status.Error(codes.FailedPrecondition, "pool probe member does not support TCP")
	}
	if leaf, ok := member.(*direct.Outbound); ok && leaf.IsEmpty() {
		_, err := netip.ParseAddrPort(authority)
		return err == nil, nil
	}
	leaf, ok := member.(interface{ PoolProbeNaiveEligible() bool })
	return ok && member.Type() == C.TypeNaive && leaf.PoolProbeNaiveEligible(), nil
}

func (s *StartedService) ProbeExitIP(ctx context.Context, request *ProbeExitIPRequest) (*ProbeExitIPResponse, error) {
	if _, err := runtimeActor(ctx); err != nil {
		return nil, err
	}
	if request == nil || request.Version != box.RuntimeExitIPProbeVersion || request.LeafTag == "" ||
		len(request.LeafTag) > 512 || proto.Size(request) > 2048 {
		return nil, status.Error(codes.InvalidArgument, "invalid exit probe request")
	}
	expected, err := runtimeExpected(request.Expected, request.ExpectedControlRevision)
	if err != nil {
		return nil, err
	}
	instance, err := s.readStartedInstance()
	if err != nil || instance.instance == nil {
		return nil, status.Error(codes.FailedPrecondition, "runtime unavailable before exit probe")
	}
	body, err := instance.instance.ProbeRuntimeExitIP(ctx, expected, request.LeafTag)
	if err == nil {
		if current, currentErr := s.readStartedInstance(); currentErr != nil || current != instance {
			err = box.ErrRuntimeExitIPSuperseded
		}
	}
	switch {
	case err == nil:
		return &ProbeExitIPResponse{Active: runtimeIdentity(expected), ControlRevision: expected.ControlRevision, LeafTag: request.LeafTag, TraceBody: body}, nil
	case errors.Is(err, box.ErrRuntimeExitIPNotAdmitted):
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, box.ErrRuntimeExitIPBusy):
		return nil, status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, box.ErrRuntimeExitIPSuperseded):
		_ = grpc.SetTrailer(ctx, metadata.Pairs("polaris-exit-ip-result", "drained"))
		return nil, status.Error(codes.Aborted, err.Error())
	case errors.Is(err, box.ErrRuntimeExitIPUncertain):
		return nil, status.Error(codes.Unavailable, err.Error())
	case ctx.Err() != nil:
		return nil, status.FromContextError(ctx.Err()).Err()
	default:
		_ = grpc.SetTrailer(ctx, metadata.Pairs("polaris-exit-ip-result", "drained"))
		return nil, status.Error(codes.Unavailable, box.ErrRuntimeExitIPUnavailable.Error())
	}
}

func (s *StartedService) LookupPublicDns(ctx context.Context, request *LookupPublicDnsRequest) (*LookupPublicDnsResponse, error) {
	if _, err := runtimeActor(ctx); err != nil {
		return nil, err
	}
	domain := request.GetDomain()
	if len(domain) > 254 || domain == "." || !M.IsDomainName(domain) {
		return nil, status.Error(codes.InvalidArgument, "invalid DNS lookup domain")
	}
	instance, err := s.readStartedInstance()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, C.DNSTimeout)
	defer cancel()
	addresses, err := instance.instance.LookupPublicDNS(ctx, domain)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil || len(addresses) == 0 {
		return nil, status.Error(codes.Unavailable, "DNS lookup failed")
	}
	if len(addresses) > 64 {
		return nil, status.Error(codes.ResourceExhausted, "DNS answer exceeds address limit")
	}
	// The App checks the complete answer, including mixed public and private addresses.
	response := &LookupPublicDnsResponse{Version: 1, Addresses: make([]string, len(addresses))}
	for index, address := range addresses {
		response.Addresses[index] = address.String()
	}
	return response, nil
}

func (s *StartedService) PlanRuntimeConfig(ctx context.Context, request *PlanRuntimeConfigRequest) (*RuntimeConfigPlan, error) {
	actor, err := runtimeActor(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || request.ContractVersion != box.RuntimeConfigContractVersion {
		return nil, status.Error(codes.InvalidArgument, "unsupported runtime contract version")
	}
	policy := box.RuntimeClientImpactPolicyVersion(request.ClientImpactPolicyVersion)
	if policy != box.RuntimeClientImpactPolicyLegacy && policy != box.RuntimeClientImpactPolicyExplicit {
		return nil, status.Error(codes.InvalidArgument, "unsupported client impact policy version")
	}
	expected, err := runtimeExpected(request.Expected, request.ExpectedControlRevision)
	if err != nil {
		return nil, err
	}
	instance, inheritedOverrides, err := s.runtimePlanInstance()
	if err != nil {
		return nil, err
	}
	if len(request.ConfigContent) == 0 || len(request.ConfigContent) > 4<<20 {
		return nil, status.Error(codes.ResourceExhausted, "runtime configuration input budget exceeded")
	}
	overrides := inheritedOverrides
	if request.Overrides != nil {
		overrides = &OverrideOptions{AutoRedirect: request.Overrides.AutoRedirect, IncludePackage: append([]string(nil), request.Overrides.IncludePackage...), ExcludePackage: append([]string(nil), request.Overrides.ExcludePackage...)}
	}
	// Reuse the pure existing parse/override/OOM projection, without acquiring
	// directory resources, constructing an Instance, or publishing a snapshot.
	prepared, err := s.prepareInstance(ctx, request.ConfigContent, overrides)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid runtime configuration")
	}
	effective, err := json.MarshalContext(prepared.ctx, prepared.options)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid effective configuration")
	}
	if len(request.SelectorIntents) > 256 {
		return nil, status.Error(codes.ResourceExhausted, "selector intent budget exceeded")
	}
	var intents []box.RuntimeSelectorIntent
	for _, intent := range request.SelectorIntents {
		if intent == nil {
			return nil, status.Error(codes.InvalidArgument, "nil selector intent")
		}
		intents = append(intents, box.RuntimeSelectorIntent{Group: intent.Group, Selected: intent.Selected, PinCurrentTCP: intent.PinCurrentTcp, ExpectedSelectionPath: append([]string(nil), intent.ExpectedSelectionPath...)})
	}
	oomOptions, _ := oomkiller.HostOptionsFromContext(prepared.ctx)
	ctx = oomkiller.ContextWithHostOptions(ctx, oomOptions)
	plan, err := instance.PlanRuntimeConfigWithClientImpactPolicy(ctx, actor, expected, effective, intents, policy)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &RuntimeConfigPlan{ContractVersion: plan.ContractVersion, PlanId: plan.PlanID, TransactionId: plan.TransactionID, Expected: runtimeIdentity(plan.Expected), CandidateDigest: plan.CandidateDigest, DependencyDigest: plan.DependencyDigest, ImpactDigest: plan.ImpactDigest, Impacts: runtimeImpacts(plan.Impacts), Errors: runtimeErrors(plan.Errors), ExpiresAtUnixMilli: plan.ExpiresAtUnixMilli, Applicable: plan.Applicable, NoOp: plan.NoOp, ExpectedControlRevision: plan.Expected.ControlRevision, ClientImpactPolicyVersion: uint32(plan.ClientImpactPolicyVersion), ImpactConfirmationRequired: plan.ImpactConfirmationRequired}, nil
}

func (s *StartedService) ApplyRuntimeConfig(ctx context.Context, request *ApplyRuntimeConfigRequest) (*RuntimeConfigOperation, error) {
	actor, err := runtimeActor(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || request.ContractVersion != box.RuntimeConfigContractVersion {
		return nil, status.Error(codes.InvalidArgument, "unsupported runtime contract version")
	}
	expected, err := runtimeExpected(request.Expected, request.ExpectedControlRevision)
	if err != nil {
		return nil, err
	}
	instance, err := s.runtimeInstance()
	if err != nil {
		return nil, err
	}
	operation, err := instance.ApplyRuntimeConfig(ctx, actor, box.RuntimeConfigApply{ContractVersion: request.ContractVersion, PlanID: request.PlanId, TransactionID: request.TransactionId, Expected: expected, CandidateDigest: request.CandidateDigest, AcceptedImpactDigest: request.AcceptedImpactDigest})
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return runtimeOperation(operation), nil
}

func (s *StartedService) GetRuntimeConfigStatus(ctx context.Context, request *RuntimeConfigStatusRequest) (*RuntimeConfigStatus, error) {
	actor, err := runtimeActor(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || request.ContractVersion != box.RuntimeConfigContractVersion {
		return nil, status.Error(codes.InvalidArgument, "unsupported runtime contract version")
	}
	instance, err := s.runtimeInstance()
	if err != nil {
		return nil, err
	}
	current, err := instance.GetRuntimeConfigStatus(actor, request.RuntimeIncarnation, request.TransactionId)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	result := &RuntimeConfigStatus{PersistenceMode: current.PersistenceMode, DurableDesiredStateDigest: current.DurableDesiredStateDigest, DurableDesiredStateRevision: current.DurableDesiredStateRevision, DurableOwnerReloadAcknowledged: current.DurableOwnerReloadAcknowledged, ContractVersion: current.ContractVersion, Active: runtimeIdentity(current.Active), LookupState: RuntimeLookupState(RuntimeLookupState_value[current.LookupState]), DurableAppliedDigest: current.DurableAppliedDigest, ControlRevision: current.Active.ControlRevision}
	if current.Operation != nil {
		result.Operation = runtimeOperation(*current.Operation)
	}
	if current.LookupState == "ACTIVE_ONLY" {
		_ = grpc.SetHeader(ctx, metadata.Pairs("x-polaris-probe-select-condition", "1"))
	}
	return result, nil
}

func (s *StartedService) AcknowledgeRuntimePersistence(ctx context.Context, request *RuntimePersistenceAcknowledgementRequest) (*RuntimeConfigOperation, error) {
	actor, err := runtimeActor(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || request.ContractVersion != box.RuntimeConfigContractVersion {
		return nil, status.Error(codes.InvalidArgument, "unsupported runtime contract version")
	}
	active, err := runtimeExpected(request.Active, request.ControlRevision)
	if err != nil {
		return nil, err
	}
	instance, err := s.runtimeInstance()
	if err != nil {
		return nil, err
	}
	operation, err := instance.AcknowledgeRuntimePersistence(ctx, actor, box.RuntimePersistenceAcknowledgement{
		ContractVersion: request.ContractVersion, TransactionID: request.TransactionId, Active: active,
		PersistenceMode: request.PersistenceMode, DesiredStateDigest: request.DesiredStateDigest, DesiredStateRevision: request.DesiredStateRevision,
	})
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return runtimeOperation(operation), nil
}

func (s *StartedService) RetryRuntimePersistence(ctx context.Context, request *RuntimePersistenceRetryRequest) (*RuntimeConfigOperation, error) {
	actor, err := runtimeActor(ctx)
	if err != nil {
		return nil, err
	}
	if request == nil || request.ContractVersion != box.RuntimeConfigContractVersion {
		return nil, status.Error(codes.InvalidArgument, "unsupported runtime contract version")
	}
	active, err := runtimeExpected(request.Active, request.ControlRevision)
	if err != nil {
		return nil, err
	}
	instance, err := s.runtimeInstance()
	if err != nil {
		return nil, err
	}
	operation, err := instance.RetryRuntimePersistence(ctx, actor, box.RuntimePersistenceRetry{
		ContractVersion: request.ContractVersion, TransactionID: request.TransactionId, Active: active, PersistenceMode: request.PersistenceMode,
	})
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return runtimeOperation(operation), nil
}

package boxruntime

import (
	"cmp"
	"context"
	"errors"
	"net"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

type runtimeClientEndpointFixture struct {
	adapter.Endpoint
	events      *[]string
	name        string
	deviceName  string
	stageErr    error
	waitErr     error
	validateErr error
	closeErr    error
	restoreErr  error
}

func (f *runtimeClientEndpointFixture) Tag() string { return f.name }

func (f *runtimeClientEndpointFixture) RuntimeSystemDeviceName() string { return f.deviceName }

func (f *runtimeClientEndpointFixture) RuntimeValidate() error {
	*f.events = append(*f.events, f.name+":validate")
	return f.validateErr
}

func (f *runtimeClientEndpointFixture) RuntimeStagePhysical(context.Context) error {
	*f.events = append(*f.events, f.name+":stage")
	return f.stageErr
}

func (f *runtimeClientEndpointFixture) RuntimeCloseAndWait() error {
	*f.events = append(*f.events, f.name+":close")
	return f.closeErr
}

func (f *runtimeClientEndpointFixture) RuntimePreparePublication() (func(), error) {
	*f.events = append(*f.events, f.name+":prepare")
	return func() { *f.events = append(*f.events, f.name+":publish") }, nil
}

func TestRuntimeClientEndpointStageFailureCompensatesWithoutPublishing(t *testing.T) {
	var events []string
	a := &runtimeClientEndpointFixture{events: &events, name: "a"}
	b := &runtimeClientEndpointFixture{events: &events, name: "b", stageErr: errors.New("stage failed")}
	tx := runtimeEndpointTransaction{clients: runtimeClientEndpointTransaction{next: []runtimePreparedClientEndpoint{a, b}}}
	if tx.stageDevices(context.Background(), nil) == nil {
		t.Fatal("expected stage failure")
	}
	if len(tx.clients.publish) != 0 {
		t.Fatal("failed stage published callbacks")
	}
	if err := tx.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	expected := []string{"a:validate", "b:validate", "a:stage", "b:stage", "b:close", "a:close"}
	if !reflect.DeepEqual(events, expected) {
		t.Fatalf("events %v", events)
	}
}

func TestRuntimeClientEndpointPublicationIsExplicit(t *testing.T) {
	var events []string
	a := &runtimeClientEndpointFixture{events: &events, name: "a"}
	tx := runtimeEndpointTransaction{clients: runtimeClientEndpointTransaction{next: []runtimePreparedClientEndpoint{a}}}
	if err := tx.stageDevices(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := tx.clients.preparePublication(); err != nil {
		t.Fatal(err)
	}
	if events[len(events)-1] != "a:prepare" {
		t.Fatal("published during preparation")
	}
	tx.clients.publish[0]()
	if events[len(events)-1] != "a:publish" {
		t.Fatal("missing explicit publication")
	}
}

type runtimeSystemHandoffFixture struct{ *runtimeClientEndpointFixture }

func (*runtimeSystemHandoffFixture) RuntimeCanHandoffSystem() bool { return true }
func (f *runtimeSystemHandoffFixture) RuntimeWaitHandoff(context.Context) error {
	*f.events = append(*f.events, f.name+":wait")
	return f.waitErr
}

func (f *runtimeSystemHandoffFixture) RuntimeSuspendPhysical(context.Context) error {
	*f.events = append(*f.events, f.name+":suspend")
	return nil
}

func (f *runtimeSystemHandoffFixture) RuntimeRestorePhysical(context.Context) error {
	*f.events = append(*f.events, f.name+":restore")
	return f.restoreErr
}

func TestRuntimeOpenConnectInteractiveCandidateCompensates(t *testing.T) {
	var events []string
	previous := &runtimeSystemHandoffFixture{&runtimeClientEndpointFixture{name: "vpn", events: &events}}
	next := &runtimeSystemHandoffFixture{&runtimeClientEndpointFixture{name: "vpn", events: &events, waitErr: openconnect.ErrInteractiveAuthRequired}}
	tx := runtimeEndpointTransaction{clients: runtimeClientEndpointTransaction{
		next: []runtimePreparedClientEndpoint{next},
		system: runtimeSystemHandoffs{
			previous: []runtimeSystemHandoffEndpoint{previous},
			wait:     map[string]bool{"vpn": true},
		},
	}}
	err := tx.stageDevices(t.Context(), nil)
	if restoreErr := tx.Compensate(t.Context()); restoreErr != nil {
		t.Fatal(restoreErr)
	}
	expected := []string{"vpn:validate", "vpn:suspend", "vpn:stage", "vpn:wait", "vpn:close", "vpn:restore"}
	if !reflect.DeepEqual(events, expected) {
		t.Fatalf("candidate was not closed before restoring its owner: %v", events)
	}
	if !errors.Is(err, openconnect.ErrInteractiveAuthRequired) {
		t.Fatalf("interactive candidate did not abort at its readiness check: %v", err)
	}
	var restart *runtimeEndpointRestartRequiredError
	if errors.As(err, &restart) {
		t.Fatal("interactive authentication was classified as a restart")
	}
	problems := runtimePreparationErrors(errors.Join(errors.New("private-session"), err))
	if len(problems) != 2 || problems[0].Code != "PREPARATION_FAILED" || problems[1].Code != "INTERACTIVE_AUTH_REQUIRED" ||
		problems[1].Path != "endpoints" || strings.Contains(problems[1].Message, "private-session") {
		t.Fatalf("interactive handoff must report a bounded actionable reason: %+v", problems)
	}
}

func TestRuntimeClientCleanupFailureOnlyBlocksConflictingRestore(t *testing.T) {
	var events []string
	fixture := func(name string, closeErr error) *runtimeSystemHandoffFixture {
		return &runtimeSystemHandoffFixture{&runtimeClientEndpointFixture{name: name, events: &events, closeErr: closeErr}}
	}
	closeErr := errors.New("candidate cleanup failed")
	oldA, oldB := fixture("old-a", nil), fixture("old-b", nil)
	nextA, nextC := fixture("new-a", closeErr), fixture("unrelated", closeErr)
	nextA.deviceName = "explicit-a"
	nextC.deviceName = "unrelated-device"
	before := []option.Endpoint{
		{Type: C.TypeOpenVPNClient, Tag: oldA.Tag(), Options: &option.OpenVPNClientEndpointOptions{OpenVPNEndpointOptions: option.OpenVPNEndpointOptions{System: true, Name: "explicit-a"}}},
		{Type: C.TypeIKEv2Client, Tag: oldB.Tag(), Options: &option.IKEv2ClientEndpointOptions{IKEv2EndpointOptions: option.IKEv2EndpointOptions{System: true, Name: "explicit-b"}}},
	}
	after := []option.Endpoint{
		{Type: C.TypeOpenConnect, Tag: nextA.Tag(), Options: &option.OpenConnectEndpointOptions{System: true}},
		{Type: C.TypeMASQUEClient, Tag: nextC.Tag(), Options: &option.MASQUEClientEndpointOptions{System: true}},
	}
	current := []*runtimeResource{{components: map[string]*runtimeComponent{
		"endpoint:" + oldA.Tag(): {endpoint: oldA},
		"endpoint:" + oldB.Tag(): {endpoint: oldB},
	}}}
	plan, err := planRuntimeSystemHandoffs("linux", RuntimeClientImpactPolicyExplicit, before, after,
		map[string]bool{"endpoint:" + nextA.Tag(): true, "endpoint:" + nextC.Tag(): true}, current)
	if err != nil {
		t.Fatal(err)
	}
	tx := runtimeEndpointTransaction{clients: runtimeClientEndpointTransaction{next: []runtimePreparedClientEndpoint{nextA, nextC}, stopped: plan.previous, system: plan}}
	if err := tx.Compensate(t.Context()); !errors.Is(err, closeErr) || !errors.Is(tx.restoreErr, closeErr) {
		t.Fatalf("cleanup conflict was lost: %v, %v", err, tx.restoreErr)
	}
	if expected := []string{"unrelated:close", "new-a:close", "old-b:restore"}; !reflect.DeepEqual(events, expected) {
		t.Fatalf("independent endpoint did not restore: %v", events)
	}
}

func TestRuntimeClientSystemDeviceHandsOffToWireGuard(t *testing.T) {
	closeErr := errors.New("device not released")
	restoreErr := errors.New("previous device failed to reopen")
	for _, test := range []struct {
		name       string
		closeErr   error
		restoreErr error
		events     []string
	}{
		{name: "clean", events: []string{"old:suspend", "wg:stage", "other:suspend", "wg:close", "other:restore", "old:restore"}},
		{name: "close failed", closeErr: closeErr, events: []string{"old:suspend", "wg:stage", "other:suspend", "wg:close", "other:restore"}},
		{name: "restore failed", restoreErr: restoreErr, events: []string{"old:suspend", "wg:stage", "other:suspend", "wg:close", "other:restore", "old:restore"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var events []string
			old := &runtimeSystemHandoffFixture{&runtimeClientEndpointFixture{name: "old", deviceName: "shared", events: &events, restoreErr: test.restoreErr}}
			other := &runtimeSystemHandoffFixture{&runtimeClientEndpointFixture{name: "other", deviceName: "unrelated", events: &events}}
			wg := &runtimeClientEndpointFixture{name: "wg", events: &events, closeErr: test.closeErr}
			before := []option.Endpoint{
				{Type: C.TypeOpenConnect, Tag: old.Tag(), Options: &option.OpenConnectEndpointOptions{System: true}},
				{Type: C.TypeOpenConnect, Tag: other.Tag(), Options: &option.OpenConnectEndpointOptions{System: true}},
			}
			after := []option.Endpoint{
				{Type: C.TypeWireGuard, Tag: wg.Tag(), Options: &option.WireGuardEndpointOptions{System: true, Name: "shared"}},
				{Type: C.TypeWireGuard, Tag: "userspace", Options: &option.WireGuardEndpointOptions{Name: "unrelated"}},
			}
			current := []*runtimeResource{{components: map[string]*runtimeComponent{
				"endpoint:old": {endpoint: old}, "endpoint:other": {endpoint: other},
			}}}
			plan, err := planRuntimeSystemHandoffs("linux", RuntimeClientImpactPolicyExplicit, before, after,
				map[string]bool{"endpoint:wg": true, "endpoint:userspace": true}, current)
			if err != nil || !reflect.DeepEqual(plan.conflicts[old.Tag()], []string{wg.Tag()}) {
				t.Fatalf("previous system owner must account for the WireGuard candidate: %v, %v", plan.conflicts, err)
			}
			tx := runtimeClientEndpointTransaction{system: plan}
			if err := tx.suspendSystem(t.Context(), plan.beforeWireGuard); err != nil {
				t.Fatal(err)
			}
			if err := wg.RuntimeStagePhysical(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := tx.stage(t.Context()); err != nil {
				t.Fatal(err)
			}
			var closeFailed runtimeEndpointCleanupFailures
			if err := closeRuntimeEndpointCandidates([]*runtimeClientEndpointFixture{wg}, &closeFailed); !errors.Is(err, test.closeErr) {
				t.Fatalf("candidate cleanup result: %v", err)
			}
			if err := tx.restorePrevious(t.Context(), closeFailed); err != nil {
				t.Fatal(err)
			}
			if expected := cmp.Or(test.closeErr, test.restoreErr); !errors.Is(tx.restoreErr, expected) {
				t.Fatalf("restoration failure was lost: %v", tx.restoreErr)
			}
			if !reflect.DeepEqual(events, test.events) {
				t.Fatalf("incorrect system device handoff order: %v", events)
			}
		})
	}
}

func TestRuntimeClientEndpointSystemDevicePreflight(t *testing.T) {
	endpoints := []option.Endpoint{
		{Type: C.TypeIKEv2Client, Tag: "vpn", Options: &option.IKEv2ClientEndpointOptions{System: true}},
		{Type: C.TypeOpenConnect, Tag: "vpn", Options: &option.OpenConnectEndpointOptions{System: true}},
		{Type: C.TypeOpenVPNClient, Tag: "vpn", Options: &option.OpenVPNClientEndpointOptions{System: true}},
		{Type: C.TypeMASQUEClient, Tag: "vpn", Options: &option.MASQUEClientEndpointOptions{System: true}},
	}
	for _, endpoint := range endpoints {
		t.Run(endpoint.Type, func(t *testing.T) {
			config := option.Options{Endpoints: []option.Endpoint{endpoint}}
			instance := &Box{runtime: &runtimeCoordinator{ctx: context.Background()}}
			changed := map[string]bool{"endpoint:vpn": true}
			requireRestart := func(err error) {
				t.Helper()
				var plan *runtimeEndpointRestartRequiredError
				if !errors.As(err, &plan) || plan.detail.Code != "RESTART_REQUIRED" || plan.detail.Path != "endpoints.vpn" {
					t.Fatalf("expected a restart for endpoints.vpn, got %v", err)
				}
			}

			_, err := instance.preflightRuntimeEndpoints(RuntimeClientImpactPolicyExplicit, config, changed)
			if C.IsLinux || C.IsDarwin && !C.IsIos || C.IsWindows && endpoint.Type != C.TypeMASQUEClient {
				// A new system device has no previous owner to reconnect.
				if err != nil {
					t.Fatalf("explicit addition should hand off the device: %v", err)
				}
				_, err = instance.preflightRuntimeEndpoints(0, config, changed)
			}
			requireRestart(err)
			instance.runtime.options = config
			if _, err := instance.preflightRuntimeEndpoints(RuntimeClientImpactPolicyExplicit, config, nil); err != nil {
				t.Fatalf("unrelated edit should retain the system device: %v", err)
			}
			_, err = instance.preflightRuntimeEndpoints(RuntimeClientImpactPolicyExplicit, config, changed)
			requireRestart(err)
			_, err = instance.preflightRuntimeEndpoints(RuntimeClientImpactPolicyExplicit, option.Options{}, nil)
			requireRestart(err)
		})
	}
}

func TestRuntimeSystemDeviceHandoffPlatforms(t *testing.T) {
	endpoints := map[string]option.Endpoint{
		C.TypeIKEv2Client:   {Type: C.TypeIKEv2Client, Tag: "vpn", Options: &option.IKEv2ClientEndpointOptions{System: true}},
		C.TypeOpenConnect:   {Type: C.TypeOpenConnect, Tag: "vpn", Options: &option.OpenConnectEndpointOptions{System: true}},
		C.TypeOpenVPNClient: {Type: C.TypeOpenVPNClient, Tag: "vpn", Options: &option.OpenVPNClientEndpointOptions{System: true}},
		C.TypeMASQUEClient:  {Type: C.TypeMASQUEClient, Tag: "vpn", Options: &option.MASQUEClientEndpointOptions{System: true}},
	}
	replaced := map[string]bool{"endpoint:vpn": true}
	for _, test := range []struct {
		goos, endpointType string
		policy             RuntimeClientImpactPolicyVersion
		handoff            bool
	}{
		{"linux", C.TypeMASQUEClient, RuntimeClientImpactPolicyExplicit, true},
		{"darwin", C.TypeMASQUEClient, RuntimeClientImpactPolicyExplicit, true},
		{"windows", C.TypeOpenConnect, RuntimeClientImpactPolicyExplicit, true},
		{"windows", C.TypeOpenVPNClient, RuntimeClientImpactPolicyExplicit, true},
		{"windows", C.TypeIKEv2Client, RuntimeClientImpactPolicyExplicit, true},
		{"windows", C.TypeOpenVPNClient, 0, false},
		{"windows", C.TypeMASQUEClient, RuntimeClientImpactPolicyExplicit, false},
		{"ios", C.TypeOpenVPNClient, RuntimeClientImpactPolicyExplicit, false},
	} {
		plan, err := planRuntimeSystemHandoffs(test.goos, test.policy, nil, []option.Endpoint{endpoints[test.endpointType]}, replaced, nil)
		var restart *runtimeEndpointRestartRequiredError
		if test.handoff && (err != nil || !plan.wait["vpn"]) || !test.handoff && !errors.As(err, &restart) {
			t.Fatalf("%s %s policy %d: handoff %v, got wait %v err %v", test.goos, test.endpointType, test.policy, test.handoff, plan.wait, err)
		}
	}
	// The protocol constructors install the handoff owner by the same rule.
	// Windows installs it only for an IKEv2, OpenVPN or OpenConnect system device: a
	// userspace client keeps its restart, so an OpenConnect fixed DTLS port
	// that cannot move in place is not stopped before its successor starts.
	for _, test := range []struct {
		goos, endpointType string
		system, handoff    bool
	}{
		{"linux", C.TypeOpenConnect, false, true},
		{"android", C.TypeOpenVPNClient, false, true},
		{"darwin", C.TypeMASQUEClient, false, true},
		{"windows", C.TypeOpenConnect, true, true},
		{"windows", C.TypeOpenVPNClient, true, true},
		{"windows", C.TypeOpenConnect, false, false},
		{"windows", C.TypeOpenVPNClient, false, false},
		{"windows", C.TypeMASQUEClient, true, false},
		{"windows", C.TypeWireGuard, true, false},
		{"ios", C.TypeOpenConnect, true, false},
	} {
		if got := C.RuntimeClientHandoff(test.goos, test.endpointType, test.system); got != test.handoff {
			t.Fatalf("%s %s system %v: handoff %v, got %v", test.goos, test.endpointType, test.system, test.handoff, got)
		}
	}
	// A Windows OpenVPN device may hand off to a userspace MASQUE candidate,
	// but never to a MASQUE system device.
	before := []option.Endpoint{endpoints[C.TypeOpenVPNClient]}
	userspace := option.Endpoint{Type: C.TypeMASQUEClient, Tag: "vpn", Options: &option.MASQUEClientEndpointOptions{}}
	for _, test := range []struct {
		after  option.Endpoint
		reason string
	}{
		{userspace, "system device has no restorable owner"},
		{endpoints[C.TypeMASQUEClient], "system device handoff requires restart"},
	} {
		_, err := planRuntimeSystemHandoffs("windows", RuntimeClientImpactPolicyExplicit, before, []option.Endpoint{test.after}, replaced, nil)
		var restart *runtimeEndpointRestartRequiredError
		if !errors.As(err, &restart) || restart.detail.Message != test.reason {
			t.Fatalf("expected %q, got %v", test.reason, err)
		}
	}
}

func TestRuntimeWireGuardSystemAdditionRequiresExplicitLinuxPolicy(t *testing.T) {
	options := option.Options{Endpoints: []option.Endpoint{{
		Type: C.TypeWireGuard, Tag: "wg", Options: &option.WireGuardEndpointOptions{System: true},
	}}}
	instance := &Box{runtime: &runtimeCoordinator{ctx: context.Background()}}
	replacements := map[string]bool{"endpoint:wg": true}
	_, err := instance.preflightRuntimeEndpoints(0, options, replacements)
	var restart *runtimeEndpointRestartRequiredError
	if !errors.As(err, &restart) {
		t.Fatalf("legacy clients require restart, got %v", err)
	}
	impacts, err := instance.preflightRuntimeEndpoints(RuntimeClientImpactPolicyExplicit, options, replacements)
	if C.IsLinux || C.IsDarwin && !C.IsIos {
		if err != nil || len(impacts) != 0 {
			t.Fatalf("first system device should have no old sessions to reset: %v %v", impacts, err)
		}
	} else if !errors.As(err, &restart) {
		t.Fatalf("unverified platform should require restart, got %v", err)
	}
}

func TestRuntimeWireGuardSharedPeerReplacementRequiresConfirmation(t *testing.T) {
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.org"), nil)
	wireguard.RegisterEndpoint(service.FromContext[adapter.EndpointRegistry](f.ctx).(*endpoint.Registry))
	original := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `"outbounds":`, `"endpoints":[{
		"type":"wireguard","tag":"wg","address":["192.0.2.17/32"],
		"private_key":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"on_demand":true,"peers":[{
			"address":"127.0.0.1","port":51820,"public_key":"AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			"allowed_ips":["192.0.2.0/24"]
		}]
	}],"outbounds":`, 1)
	if err := json.UnmarshalContext(f.ctx, []byte(original), &options.Options); err != nil {
		t.Fatal(err)
	}
	instance, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	f.box = instance
	t.Cleanup(func() {
		if err := instance.CloseWithResult(); err != nil {
			t.Error(err)
		}
	})
	f.start(t)
	before := f.identity()
	changed := strings.Replace(original, "192.0.2.17", "192.0.2.18", 1)
	for _, test := range []struct {
		name, content string
		policy        RuntimeClientImpactPolicyVersion
		confirm       bool
		restart       bool
	}{
		{name: "same peer with a new tunnel address", content: changed, policy: RuntimeClientImpactPolicyExplicit, confirm: true},
		{name: "legacy client", content: changed, policy: RuntimeClientImpactPolicyLegacy, restart: true},
		{name: "equivalent clamped local key", content: strings.Replace(changed, "AQAAAA", "AgAAAA", 1), policy: RuntimeClientImpactPolicyExplicit, confirm: true},
		{name: "different local key", content: strings.Replace(changed, "AQAAAA", "AQEAAA", 1), policy: RuntimeClientImpactPolicyExplicit},
		{name: "different remote key", content: strings.Replace(changed, "AwAAAA", "BAAAAA", 1), policy: RuntimeClientImpactPolicyExplicit},
		{name: "same remote key at a different configured target", content: strings.Replace(changed, "127.0.0.1", "peer-alias.test", 1), policy: RuntimeClientImpactPolicyExplicit, confirm: true},
		{name: "renamed endpoint", content: strings.Replace(original, `"tag":"wg"`, `"tag":"renamed"`, 1), policy: RuntimeClientImpactPolicyExplicit, confirm: true},
		{name: "new userspace name", content: strings.Replace(original, `"tag":"wg"`, `"tag":"wg","name":"wg-new"`, 1), policy: RuntimeClientImpactPolicyExplicit},
		{name: "new userspace name and tunnel address", content: strings.Replace(changed, `"tag":"wg"`, `"tag":"wg","name":"wg-new"`, 1), policy: RuntimeClientImpactPolicyExplicit, confirm: true},
		{name: "other DNS server", content: strings.Replace(original, "192.0.2.53", "192.0.2.54", 1), policy: RuntimeClientImpactPolicyExplicit},
		{name: "unchanged endpoint", content: strings.Replace(original, "example.org", "unrelated.invalid", 1), policy: RuntimeClientImpactPolicyExplicit},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, err := instance.PlanRuntimeConfigWithClientImpactPolicy(t.Context(), "actor-a", before, []byte(test.content), nil, test.policy)
			if err != nil {
				t.Fatal(err)
			}
			if test.restart {
				if plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "RESTART_REQUIRED" || plan.Errors[0].Path != "endpoints.wg" {
					t.Fatalf("expected an endpoint-specific restart, got %+v", plan)
				}
				return
			}
			if !plan.Applicable || plan.ImpactConfirmationRequired != test.confirm {
				t.Fatalf("wrong confirmation for a userspace WireGuard change: %+v", plan)
			}
			if test.confirm {
				var impacts []RuntimeImpact
				for _, impact := range plan.Impacts {
					if impact.ReconnectRequired {
						impacts = append(impacts, impact)
					}
				}
				if len(impacts) != 1 || impacts[0].Path != "endpoints.wg" || impacts[0].UpdateClass != "AFFECTED_RECONNECT" {
					t.Fatalf("expected only the changed endpoint to reconnect, got %+v", impacts)
				}
			}
			if f.identity() != before {
				t.Fatal("planning changed the active generation")
			}
		})
	}
}

func TestRuntimeWireGuardHandoffReusesOnlyStoppedFixedPort(t *testing.T) {
	options := option.WireGuardEndpointOptions{ListenPort: 51820}
	prior := testPreparedRuntimeWireGuardEndpoint(t, options)
	owners := []*runtimeResource{{components: map[string]*runtimeComponent{"endpoint:wg": {endpoint: prior}}}}
	next := []option.Endpoint{{Type: C.TypeWireGuard, Tag: "renamed", Options: &options}}
	replaced := map[string]bool{"endpoint:renamed": true}
	plan, err := runtimeWireGuardDeviceHandoffs(RuntimeClientImpactPolicyExplicit, next, replaced, owners, owners, false)
	if err != nil || len(plan) != 1 || plan[0].endpoint != prior || !reflect.DeepEqual(plan[0].candidates, []string{"renamed"}) {
		t.Fatalf("fixed port could not move with its previous owner: %v %v", plan, err)
	}
	if _, err := runtimeWireGuardDeviceHandoffs(RuntimeClientImpactPolicyExplicit, next, replaced, nil, owners, false); err == nil {
		t.Fatal("candidate can steal a retiring owner's port")
	}
	next = append(next, option.Endpoint{Type: C.TypeWireGuard, Tag: "wg", Options: &options})
	if _, err := runtimeWireGuardDeviceHandoffs(RuntimeClientImpactPolicyExplicit, next, replaced, owners, owners, false); err == nil {
		t.Fatal("candidate can steal a retained owner's port")
	}
}

func TestRuntimeWireGuardSystemDeviceHandsOffToClient(t *testing.T) {
	if !C.RuntimeClientHandoff(runtime.GOOS, C.TypeWireGuard, true) {
		t.Skip("system WireGuard handoff is unavailable")
	}
	for _, test := range []struct {
		name           string
		configuredName string
		assignedName   string
		conflict       bool
	}{
		{name: "fixed", configuredName: "fixed", conflict: true},
		{name: "auto same", assignedName: "fixed", conflict: true},
		{name: "auto different", assignedName: "other"},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := option.WireGuardEndpointOptions{System: true, Name: "fixed"}
			prior := testPreparedRuntimeWireGuardEndpoint(t, options)
			owners := []*runtimeResource{{components: map[string]*runtimeComponent{"endpoint:wg": {endpoint: prior}}}}
			next := []option.Endpoint{
				{Type: C.TypeOpenConnect, Tag: "renamed", Options: &option.OpenConnectEndpointOptions{System: true, Name: test.configuredName}},
				{Type: C.TypeOpenConnect, Tag: "userspace", Options: &option.OpenConnectEndpointOptions{Name: "fixed"}},
			}
			replaced := map[string]bool{"endpoint:renamed": true, "endpoint:userspace": true}
			var fixedCandidates []string
			if test.configuredName != "" {
				fixedCandidates = []string{"renamed"}
			}
			plan, err := runtimeWireGuardDeviceHandoffs(RuntimeClientImpactPolicyExplicit, next, replaced, owners, owners, false)
			if err != nil || len(plan) != 1 || plan[0].endpoint != prior || !reflect.DeepEqual(plan[0].candidates, fixedCandidates) {
				t.Fatalf("WireGuard rollback has unexpected fixed candidates: %v, %v", plan, err)
			}
			// A closed logical endpoint reports a restore attempt without opening a device.
			if err := plan[0].endpoint.RuntimeCloseAndWait(); err != nil {
				t.Fatal(err)
			}
			var events []string
			closeErr := errors.New("system client did not release device")
			candidate := &runtimeClientEndpointFixture{name: "renamed", deviceName: test.assignedName, events: &events, closeErr: closeErr}
			tx := runtimeEndpointTransaction{
				clients:   runtimeClientEndpointTransaction{next: []runtimePreparedClientEndpoint{candidate}},
				suspended: plan,
			}
			if err := tx.Compensate(t.Context()); !errors.Is(err, closeErr) ||
				errors.Is(tx.restoreErr, closeErr) != test.conflict || errors.Is(tx.restoreErr, net.ErrClosed) == test.conflict {
				t.Fatalf("old restore should be blocked only by a device conflict: %v, %v", err, tx.restoreErr)
			}
		})
	}
}

func testPreparedRuntimeWireGuardEndpoint(t *testing.T, options option.WireGuardEndpointOptions) adapter.Endpoint {
	t.Helper()
	ctx := adapter.ContextWithRuntimePreparation(t.Context())
	scope := adapter.NewScope(ctx, nil)
	owner, err := runtimegraph.NewResourceOwner(ctx, adapter.RuntimeResourceID{Incarnation: "wg", Sequence: 1}, nil, scope.Close)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		owner.Seal()
		if err := scope.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx = adapter.ContextWithConstructionScope(ctx, scope)
	ctx = adapter.ContextWithRuntimeResourceSource(ctx, owner)
	prior, err := wireguard.NewEndpoint(ctx, nil, nil, "wg", options)
	if err != nil {
		t.Fatal(err)
	}
	return prior
}

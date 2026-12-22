//go:build with_tailscale

package boxruntime

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	protocolTS "github.com/sagernet/sing-box/protocol/tailscale"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func TestRuntimeTailscaleDirectoryOverlapIsComponentBounded(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "state", "node")
	for _, test := range []struct {
		a, b    string
		overlap bool
	}{
		{root, root, true},
		{root, filepath.Join(root, "Taildrop"), true},
		{filepath.Join(root, "Taildrop"), root, true},
		{root, root + "-other", false},
		{filepath.Join(root, "a"), filepath.Join(root, "b"), false},
	} {
		if got := runtimeTailscaleDirectoriesOverlap(test.a, test.b); got != test.overlap {
			t.Fatalf("overlap(%q,%q)=%v", test.a, test.b, got)
		}
	}
}

type runtimeTailscaleAdvisoryFixture struct {
	runtimeTestPlatform
	allowed    bool
	validation []adapter.RuntimeTailscaleDirectories
}

func (*runtimeTailscaleAdvisoryFixture) RequiresRuntimeTailscaleWriter() bool { return true }
func (p *runtimeTailscaleAdvisoryFixture) ValidateRuntimeTailscaleWriter(_ string, directories adapter.RuntimeTailscaleDirectories) bool {
	p.validation = append(p.validation, directories)
	return p.allowed
}

func (*runtimeTailscaleAdvisoryFixture) ClaimRuntimeTailscaleWriter(adapter.RuntimeTailscaleWriterScope) (bool, error) {
	panic("Box reached native acquisition without the original registrar")
}

func (*runtimeTailscaleAdvisoryFixture) ReleaseRuntimeTailscaleWriter(adapter.RuntimeTailscaleWriterScope, bool) error {
	panic("Box reached native release without the original registrar")
}

func TestRuntimeTailscaleAndroidPlanRequiresCapacityAndApplyUsesOriginalRegistration(t *testing.T) {
	root := t.TempDir()
	rulePath := filepath.Join(root, "rules.json")
	if err := os.WriteFile(rulePath, runtimeTestSourceBytes("native-tailscale.test"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, options := newRuntimeTestConstruction(t, runtimeTestLocalConfig(rulePath), nil)
	options.Route.Final = "" // Constructor materializes a default that isn't in the accepted Plan bytes.
	native := &runtimeTailscaleAdvisoryFixture{}
	ctx := service.ContextWith[adapter.PlatformInterface](f.ctx, native)
	protocolTS.RegisterEndpoint(service.FromContext[adapter.EndpointRegistry](ctx).(*endpoint.Registry))
	capacity, capacityChecks := 0, 0
	ctx = adapter.ContextWithRuntimeTailscaleChildCapacity(ctx, func(count int) bool {
		capacityChecks++
		return count <= capacity
	})
	var reservations []adapter.RuntimeTailscaleChildRequest
	var observedPlanDigest string
	var frozenConstruction []byte
	ctx = adapter.ContextWithRuntimeTailscaleChildRegistrar(ctx, func(ctx context.Context, child adapter.RuntimeTailscaleChildRequest) (adapter.RuntimeTailscaleChildRegistration, error) {
		if adapter.RuntimeTailscaleStartupChild(ctx) {
			t.Error("warm Apply marked its child as part of the original startup")
		}
		reservations = append(reservations, child)
		observedPlanDigest, _ = adapter.RuntimeTailscalePlanDigest(ctx)
		frozenConstruction, _ = adapter.RuntimeTailscaleConfiguration(ctx)
		return nil, errors.New("controlled stop before the writer may acquire")
	})
	f.ctx, options.Context = ctx, ctx
	var err error
	f.box, err = New(options)
	if err != nil {
		t.Fatal(err)
	}
	clientShapeFinish(t, f)
	f.start(t)
	runtimeTestProducer(t, f).stop()
	before := f.identity()

	logOnly := options.Options
	log := *logOnly.Log
	log.Level = "debug"
	logOnly.Log = &log
	logContent, err := json.MarshalContext(ctx, logOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, plan := f.plan(t, logContent); plan.Expected != before || len(native.validation) != 0 || len(reservations) != 0 {
		t.Fatal("ordinary log-level Plan entered the Android Tailscale admission path")
	}

	directories := adapter.RuntimeTailscaleDirectories{State: filepath.Join(root, "state"), Taildrop: filepath.Join(root, "drop")}
	candidate := options.Options
	candidate.Endpoints = []option.Endpoint{{Type: C.TypeTailscale, Tag: "new-child", Options: &option.TailscaleEndpointOptions{
		OnDemand: true, StateDirectory: directories.State, TaildropDirectory: directories.Taildrop,
	}}}
	content, err := json.MarshalContext(ctx, candidate)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(code string) {
		t.Helper()
		plan, err := f.box.planRuntimeConfig(ctx, "actor-a", before, content)
		if err != nil || plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != code || len(reservations) != 0 {
			t.Fatalf("ineligible writer had an applicable Plan: %+v, %v", plan.Errors, err)
		}
	}
	reject("ANDROID_TAILSCALE_RUNTIME_CAPACITY")
	if len(native.validation) != 0 {
		t.Fatal("full original census entered native advisory validation")
	}
	capacity = 1
	reject("RESTART_REQUIRED")
	native.allowed = true
	multiple := candidate
	multiple.Endpoints = append(slices.Clone(candidate.Endpoints), option.Endpoint{
		Type: C.TypeTailscale, Tag: "other-child", Options: &option.TailscaleEndpointOptions{
			OnDemand: true, StateDirectory: filepath.Join(root, "other-state"), TaildropDirectory: filepath.Join(root, "other-drop"),
		},
	})
	multipleContent, err := json.MarshalContext(ctx, multiple)
	if err != nil {
		t.Fatal(err)
	}
	advisoryCount := len(native.validation)
	multiplePlan, err := f.box.planRuntimeConfig(ctx, "actor-a", before, multipleContent)
	hasCapacityImpact := slices.ContainsFunc(multiplePlan.Impacts, func(impact RuntimeImpact) bool {
		return impact.Path == "endpoints.new-child" && impact.UpdateClass == "RESTART_REQUIRED" && impact.ReconnectRequired
	})
	if err != nil || multiplePlan.Applicable || len(multiplePlan.Errors) != 1 ||
		multiplePlan.Errors[0].Code != "ANDROID_TAILSCALE_RUNTIME_CAPACITY" || !hasCapacityImpact ||
		len(native.validation) != advisoryCount || len(reservations) != 0 {
		t.Fatalf("two writers entered advisory validation with one available census slot: %+v, %v", multiplePlan, err)
	}
	for _, test := range []struct {
		path   string
		change func(*option.TailscaleEndpointOptions)
	}{
		{"endpoints.other-child", func(options *option.TailscaleEndpointOptions) { options.SystemInterface = true }},
		{"endpoints.new-child", func(options *option.TailscaleEndpointOptions) { options.StateDirectory = directories.State }},
	} {
		invalid := multiple
		invalid.Endpoints = slices.Clone(multiple.Endpoints)
		settings := *invalid.Endpoints[1].Options.(*option.TailscaleEndpointOptions)
		test.change(&settings)
		invalid.Endpoints[1].Options = &settings
		invalidContent, err := json.MarshalContext(ctx, invalid)
		if err != nil {
			t.Fatal(err)
		}
		checks := capacityChecks
		invalidPlan, err := f.box.planRuntimeConfig(ctx, "actor-a", before, invalidContent)
		if err != nil || invalidPlan.Applicable || len(invalidPlan.Errors) != 1 ||
			invalidPlan.Errors[0].Code != "RESTART_REQUIRED" || invalidPlan.Errors[0].Path != test.path ||
			capacityChecks != checks || len(native.validation) != advisoryCount || len(reservations) != 0 {
			t.Fatalf("candidate defect at %s did not precede the full census: %+v, %v", test.path, invalidPlan, err)
		}
	}
	plan, apply := f.plan(t, content)
	if len(reservations) != 0 || f.identity() != before {
		t.Fatal("Plan began a native reservation or changed R")
	}
	if err := os.WriteFile(rulePath, runtimeTestSourceBytes("changed-after-plan.test"), 0o600); err != nil {
		t.Fatal(err)
	}
	operation, _ := f.box.applyRuntimeConfig(ctx, "actor-a", apply)
	if len(reservations) != 1 || reservations[0].NativeWriter == nil || *reservations[0].NativeWriter != directories ||
		reservations[0].ResourceID.Incarnation != before.Incarnation || reservations[0].Generation == 0 {
		t.Fatal("Apply did not enter the original physical registration with its exact directories")
	}
	var frozen option.Options
	if err := json.UnmarshalContext(ctx, frozenConstruction, &frozen); err != nil {
		t.Fatal(err)
	}
	if observedPlanDigest != plan.CandidateDigest || runtimeDigest(frozenConstruction) == observedPlanDigest ||
		frozen.Route.RuleSet[0].Type != C.RuleSetTypeInline || frozen.Route.Final == "" ||
		!bytes.Contains(frozenConstruction, []byte("native-tailscale.test")) ||
		bytes.Contains(frozenConstruction, []byte("changed-after-plan.test")) {
		t.Fatal("native binding did not preserve the accepted digest independently of frozen constructor inputs")
	}
	if f.identity() != before || operation.Active != before {
		t.Fatal("writer failure changed the active incarnation/revision")
	}
	waitRetryState(t, f.box.runtime, func() bool {
		record := f.box.runtime.plans[apply.TransactionID]
		return record != nil && !record.inFlight && record.operation.State == "ABORTED_UNAPPLIED"
	})
}

func TestRuntimeTailscaleAndroidEmptyCandidateChecksOnlyActiveEndpointInventory(t *testing.T) {
	ctx := service.ContextWith[adapter.PlatformInterface](context.Background(), &runtimeTailscaleAdvisoryFixture{})
	old := &protocolTS.Endpoint{Adapter: endpoint.NewAdapter(C.TypeTailscale, "existing", nil, nil)}
	box := &Box{runtime: &runtimeCoordinator{ctx: ctx, resources: []*runtimeResource{{
		components: map[string]*runtimeComponent{"endpoint:existing": {endpoint: old}},
	}}}}
	// Empty candidates check the active writer inventory before any graph lookup.
	err := box.preflightRuntimeTailscaleEndpoints(option.Options{}, nil)
	var restart *runtimeEndpointRestartRequiredError
	if !errors.As(err, &restart) || restart.detail.Path != "endpoints.existing" {
		t.Fatalf("removing the active native writer did not produce a typed restart: %v", err)
	}
}

// runtimeTailscaleChildFixture stands in for the daemon registrar. Each
// registration's Abort runs inside the physical close before CloseDone, so its
// gate decides when the old writer has finished closing and whether it failed.
type runtimeTailscaleChildFixture struct {
	access         sync.Mutex
	registrations  []*runtimeTailscaleChildRegistrationFixture
	prepareErr     error
	constructedErr error
	abortErr       error
	holdAbort      bool
	domain         *adapter.TailscaleDirectoryDomain
}

type runtimeTailscaleChildRegistrationFixture struct {
	ctx         context.Context
	request     adapter.RuntimeTailscaleChildRequest
	planDigest  string
	prepareErr  error
	builtErr    error
	abortErr    error
	abortGate   chan struct{}
	nativeWait  chan bool
	gateOnce    sync.Once
	abortEnter  chan struct{}
	abortOnce   sync.Once
	constructed bool
}

func (f *runtimeTailscaleChildFixture) register(ctx context.Context, request adapter.RuntimeTailscaleChildRequest) (adapter.RuntimeTailscaleChildRegistration, error) {
	base, ok := adapter.RuntimeTailscaleChildBase(ctx)
	if !ok {
		return nil, errors.New("missing physical child base")
	}
	planDigest, _ := adapter.RuntimeTailscalePlanDigest(ctx)
	ctx = service.ContextWithPtr(service.ExtendContext(base), &adapter.TailscaleStoreRunBinding{RunNonce: "k0-run", ConfigDigest: "k0-config"})
	if f.domain != nil {
		// Like the daemon's Unix registrar, each child gets its own mapping
		// under the host's managed domain.
		mapping, err := adapter.NewTailscaleDirectoryMapping(f.domain, []adapter.TailscaleDirectoryMappingInput{{StateDirectory: request.StateDirectory, TaildropDirectory: request.TaildropDirectory}})
		if err != nil {
			return nil, err
		}
		ctx = adapter.ContextWithTailscaleDirectoryMapping(ctx, mapping)
	}
	f.access.Lock()
	defer f.access.Unlock()
	registration := &runtimeTailscaleChildRegistrationFixture{
		ctx:        ctx,
		request:    request,
		planDigest: planDigest,
		prepareErr: f.prepareErr,
		builtErr:   f.constructedErr,
		abortErr:   f.abortErr,
		abortGate:  make(chan struct{}),
		abortEnter: make(chan struct{}),
	}
	if request.NativeWriter != nil {
		registration.nativeWait = make(chan bool, 1)
	}
	if !f.holdAbort {
		registration.open()
	}
	f.registrations = append(f.registrations, registration)
	return registration, nil
}

func (f *runtimeTailscaleChildFixture) registration(t *testing.T, index int) *runtimeTailscaleChildRegistrationFixture {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.access.Lock()
		if len(f.registrations) > index {
			defer f.access.Unlock()
			return f.registrations[index]
		}
		f.access.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("missing Tailscale child registration %d", index)
		}
		time.Sleep(time.Millisecond)
	}
}

func (f *runtimeTailscaleChildFixture) openAll() {
	f.access.Lock()
	defer f.access.Unlock()
	for _, registration := range f.registrations {
		registration.open()
	}
}

func (r *runtimeTailscaleChildRegistrationFixture) open() {
	r.gateOnce.Do(func() { close(r.abortGate) })
}

func (r *runtimeTailscaleChildRegistrationFixture) Context() context.Context { return r.ctx }

func (r *runtimeTailscaleChildRegistrationFixture) Prepare(ctx context.Context) error {
	if r.prepareErr != nil {
		return r.prepareErr
	}
	return ctx.Err()
}

func (r *runtimeTailscaleChildRegistrationFixture) Constructed() error {
	if r.builtErr != nil {
		return r.builtErr
	}
	r.constructed = true
	return nil
}

func (r *runtimeTailscaleChildRegistrationFixture) Abort() error {
	r.abortOnce.Do(func() { close(r.abortEnter) })
	<-r.abortGate
	return r.abortErr
}

func (r *runtimeTailscaleChildRegistrationFixture) WaitOriginalNativeClose(retiring bool) error {
	r.nativeWait <- retiring
	<-r.abortGate
	return nil
}

func (r *runtimeTailscaleChildRegistrationFixture) closed() bool {
	select {
	case <-r.request.CloseDone:
		return true
	default:
		return false
	}
}

// newRuntimeTailscaleHotFixture starts a desktop-shaped Box (no native writer
// platform) whose Tailscale children are born through the fixture registrar.
// The control URL is a closed loopback port, so no tailnet is ever contacted.
func newRuntimeTailscaleHotFixture(t *testing.T, failedClose bool) (*runtimeTestFixture, *runtimeTailscaleChildFixture, func(...string) []byte) {
	t.Helper()
	return newRuntimeTailscaleHotFixtureIn(t, failedClose, nil, nil)
}

// A non-nil domain places every candidate under its logical root, as the App's
// managed iOS (and Windows envelope) hosts do.
func newRuntimeTailscaleHotFixtureIn(t *testing.T, failedClose bool, domain *adapter.TailscaleDirectoryDomain, native *runtimeTailscaleAdvisoryFixture) (*runtimeTestFixture, *runtimeTailscaleChildFixture, func(...string) []byte) {
	t.Helper()
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.org"), nil)
	children := &runtimeTailscaleChildFixture{domain: domain}
	ctx := adapter.ContextWithRuntimeTailscaleChildRegistrar(f.ctx, children.register)
	if domain != nil {
		ctx = adapter.ContextWithTailscaleDirectoryDomain(ctx, domain)
	}
	if native != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, native)
		ctx = adapter.ContextWithRuntimeTailscaleChildCapacity(ctx, func(int) bool { return true })
	}
	protocolTS.RegisterEndpoint(service.FromContext[adapter.EndpointRegistry](ctx).(*endpoint.Registry))
	f.ctx, options.Context = ctx, ctx
	var err error
	f.box, err = New(options)
	if err != nil {
		t.Fatal(err)
	}
	if failedClose {
		// A failed physical close keeps its stable base lease charged, so shutdown
		// cannot certify the runtime. Only bound the join; do not close the outer Box.
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if f.box.closeRuntimeResourcesContext(ctx) == nil {
				t.Error("shutdown certified a runtime that retains a failed Tailscale writer")
			}
		})
	} else {
		clientShapeFinish(t, f)
	}
	t.Cleanup(children.openAll) // runs before clientShapeFinish closes the graph
	f.start(t)
	root := t.TempDir()
	candidate := func(tags ...string) []byte {
		t.Helper()
		value := options.Options
		value.Endpoints = nil
		for _, tag := range tags {
			state, drop := filepath.Join(root, tag, "state"), filepath.Join(root, tag, "drop")
			if domain != nil {
				state = filepath.Join(domain.LogicalRoot(), tag)
				drop = filepath.Join(state, "Taildrop")
			}
			value.Endpoints = append(value.Endpoints, option.Endpoint{Type: C.TypeTailscale, Tag: tag, Options: &option.TailscaleEndpointOptions{
				StateDirectory:    state,
				TaildropDirectory: drop,
				ControlURL:        "http://127.0.0.1:1",
				Hostname:          "k0-" + tag,
			}})
		}
		content, err := json.MarshalContext(ctx, value)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	return f, children, candidate
}

func runtimeTailscaleApply(t *testing.T, f *runtimeTestFixture, content []byte) RuntimeConfigApply {
	t.Helper()
	_, request := f.plan(t, content)
	operation, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || !strings.HasPrefix(operation.State, "COMMITTED") {
		t.Fatalf("candidate did not commit: %+v, %v", operation, err)
	}
	return request
}

func runtimeTailscaleRestartRequired(t *testing.T, f *runtimeTestFixture, content []byte) {
	t.Helper()
	plan, err := f.box.planRuntimeConfig(context.Background(), "actor-a", f.identity(), content)
	if err != nil || plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "RESTART_REQUIRED" || plan.Errors[0].Path != "endpoints.node" {
		t.Fatalf("re-adding a directory still owned by a retiring writer was not a restart: %+v, %v", plan.Errors, err)
	}
}

func runtimeTailscaleRetirement(f *runtimeTestFixture, request RuntimeConfigApply) string {
	record := f.box.runtime.plans[request.TransactionID]
	if record == nil || record.operation == nil {
		return ""
	}
	return record.operation.RetirementState
}

func TestRuntimeTailscaleFixedInterfacePlanWaitsForRetiredOwner(t *testing.T) {
	f, _, candidate := newRuntimeTailscaleHotFixture(t, false)
	if (runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows") &&
		!slices.Contains(f.box.RuntimeCapabilities().TailscaleHotFeatures, "ts-system-interface-v1") {
		t.Fatal("desktop Core does not advertise system-interface hot apply")
	}
	// Use a logical endpoint and the real resource catalog so Plan can check
	// the allocation without opening a privileged system device in this test.
	ctx := adapter.ContextWithRuntimePreparation(f.ctx)
	id := adapter.RuntimeResourceID{Incarnation: f.identity().Incarnation, Sequence: 100_000}
	scope := adapter.NewScope(ctx, f.box.logFactory.NewLogger("system-interface-fixture"))
	owner, err := runtimegraph.NewResourceOwner(ctx, id, nil, scope.Close)
	if err != nil {
		t.Fatal(err)
	}
	hold, err := owner.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Seal()
	defer func() {
		if hold != nil {
			hold.Release()
		}
	}()
	ctx = adapter.ContextWithRuntimeResourceSource(adapter.ContextWithConstructionScope(ctx, scope), owner)
	prior, err := protocolTS.NewEndpoint(ctx, nil, f.box.logFactory.NewLogger("system-interface-fixture"), "prior", option.TailscaleEndpointOptions{
		SystemInterface: true, SystemInterfaceName: "polaris-ts",
		StateDirectory: filepath.Join(t.TempDir(), "prior"), TaildropDirectory: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.box.runtime.access.Lock()
	f.box.runtime.catalog[id] = &runtimeResource{id: id, owner: owner, networkReady: true, components: map[string]*runtimeComponent{
		"endpoint:prior": {endpoint: prior},
	}}
	f.box.runtime.access.Unlock()
	content := func(name string) []byte {
		var configuration option.Options
		if err := json.UnmarshalContext(f.ctx, candidate("node"), &configuration); err != nil {
			t.Fatal(err)
		}
		options := configuration.Endpoints[0].Options.(*option.TailscaleEndpointOptions)
		options.SystemInterface, options.SystemInterfaceName = true, name
		encoded, err := json.MarshalContext(f.ctx, configuration)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	fixed := content("polaris-ts")
	assertConflict := func() {
		t.Helper()
		plan, err := f.box.planRuntimeConfig(f.ctx, "actor-a", f.identity(), fixed)
		if err != nil || plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "RESTART_REQUIRED" || plan.Errors[0].Path != "endpoints.node" || !strings.Contains(plan.Errors[0].Message, "fixed system interface") {
			t.Fatalf("fixed interface overlap did not reject the Plan: %+v, %v", plan.Errors, err)
		}
	}
	assertConflict()
	f.plan(t, content("")) // Automatically allocated utuns do not share a fixed name.
	owner.Seal()
	assertConflict()
	hold.Release()
	hold = nil
	waitCtx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	if err := owner.WaitClosed(waitCtx); err != nil {
		t.Fatal(err)
	}
	f.plan(t, fixed)
}

func TestRuntimeTailscaleRoutePrefsKeepWriter(t *testing.T) {
	f, children, candidate := newRuntimeTailscaleHotFixture(t, false)
	var config option.Options
	if err := json.UnmarshalContext(f.ctx, candidate("node"), &config); err != nil {
		t.Fatal(err)
	}
	options := config.Endpoints[0].Options.(*option.TailscaleEndpointOptions)
	options.AdvertiseExitNode = true
	encode := func() []byte {
		t.Helper()
		content, err := json.MarshalContext(f.ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	apply := func() {
		t.Helper()
		_, request := runtimeClientPlan(t, f, encode())
		operation, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request)
		if err != nil || !strings.HasPrefix(operation.State, "COMMITTED") || operation.Active.Incarnation != request.Expected.Incarnation {
			t.Fatalf("route preferences did not commit in the same Core: %+v, %v", operation, err)
		}
	}
	apply()
	writer := runtimeTailscaleLogicalEndpoint(t, f, "node").NATIdentity()
	child := children.registration(t, 0)
	first := []netip.Prefix{netip.MustParsePrefix("10.33.0.0/16"), netip.MustParsePrefix("fd00:33::/48")}
	replacement := []netip.Prefix{netip.MustParsePrefix("10.44.0.0/16")}
	for _, step := range []struct {
		accept bool
		routes []netip.Prefix
	}{
		{accept: true, routes: first},
		{accept: true, routes: replacement},
		{accept: false, routes: replacement},
		{accept: false},
		{accept: true, routes: first},
	} {
		options.AcceptRoutes, options.AdvertiseRoutes = step.accept, step.routes
		apply()
		current := runtimeTailscaleLogicalEndpoint(t, f, "node")
		actual := current.RuntimePhysicalOptions()
		if current.NATIdentity() != writer || child.closed() || actual.AcceptRoutes != step.accept || !slices.Equal(actual.AdvertiseRoutes, step.routes) {
			t.Fatalf("route preferences %v, %v did not follow the same Tailscale writer", step.accept, step.routes)
		}
	}
	options.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	_, request := runtimeClientPlan(t, f, encode())
	failed, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request)
	current := runtimeTailscaleLogicalEndpoint(t, f, "node")
	if err != nil || !strings.HasPrefix(failed.State, "ABORT") || failed.Active != request.Expected ||
		current.NATIdentity() != writer || child.closed() || !slices.Equal(current.RuntimePhysicalOptions().AdvertiseRoutes, first) {
		t.Fatalf("invalid advertised subnet changed the active writer: %+v, %v", failed, err)
	}
	options.AdvertiseRoutes = first
	options.Hostname = "new-name"
	runtimeTailscaleRestartRequired(t, f, encode())
}

func TestRuntimeTailscaleReAddSameDirectoryWaitsForRetiredWriterClose(t *testing.T) {
	t.Run("desktop", func(t *testing.T) {
		f, children, candidate := newRuntimeTailscaleHotFixture(t, false)
		checkRuntimeTailscaleReAdd(t, f, children, candidate, false)
	})
	t.Run("renamed desktop endpoint shares the physical writer", func(t *testing.T) {
		f, children, candidate := newRuntimeTailscaleHotFixture(t, false)
		originalConfig := candidate("node")
		runtimeTailscaleApply(t, f, originalConfig)
		original := runtimeTailscaleLogicalEndpoint(t, f, "node")
		writer := original.NATIdentity()
		if writer == nil {
			t.Fatal("missing original physical writer")
		}
		child := children.registration(t, 0)
		// Only rename the logical tag. Native writer options and directories
		// must still resolve to the same device.
		renamedConfig := bytes.Replace(originalConfig, []byte(`"tag":"node"`), []byte(`"tag":"renamed"`), 1)
		runtimeTailscaleApply(t, f, renamedConfig)
		renamed := runtimeTailscaleLogicalEndpoint(t, f, "renamed")
		if renamed == original || renamed.NATIdentity() != writer || child.closed() {
			t.Fatal("renamed logical endpoint did not retain the live physical writer")
		}
	})
	t.Run("Android", func(t *testing.T) {
		f, children, candidate := newRuntimeTailscaleHotFixtureIn(t, false, nil, &runtimeTailscaleAdvisoryFixture{allowed: true})
		checkRuntimeTailscaleReAdd(t, f, children, candidate, true)
	})
	t.Run("Android writer shared with retained DNS generation", func(t *testing.T) {
		f, children, candidate := newRuntimeTailscaleHotFixtureIn(t, false, nil, &runtimeTailscaleAdvisoryFixture{allowed: true})
		runtimeTailscaleApply(t, f, candidate("node"))
		child := children.registration(t, 0)
		prior := runtimeTailscaleLogicalEndpoint(t, f, "node")
		lease, _, connected, err := f.box.AcquireRuntimeAPI()
		if err != nil || !connected {
			t.Fatalf("reserve the original logical graph: %v", err)
		}
		defer func() {
			if lease != nil {
				lease.Release()
			}
		}()
		dnsChange := func(content []byte) []byte {
			return bytes.Replace(content, []byte("192.0.2.53"), []byte("192.0.2.54"), 1)
		}
		runtimeTailscaleApply(t, f, dnsChange(candidate("node")))
		current := runtimeTailscaleLogicalEndpoint(t, f, "node")
		if current == prior || current.NATIdentity() != prior.NATIdentity() {
			t.Fatal("DNS rebuild did not share the original physical writer")
		}
		var owner *runtimeResource
		f.box.runtime.access.Lock()
		for _, resource := range f.box.runtime.resources {
			for _, component := range resource.components {
				if component.endpoint == current {
					owner = resource
				}
			}
		}
		f.box.runtime.access.Unlock()
		removal := runtimeTailscaleApply(t, f, dnsChange(candidate()))
		if owner == nil {
			t.Fatal("missing latest logical owner")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := owner.owner.WaitClosed(ctx); err != nil {
			t.Fatal("latest logical owner did not retire", err)
		}
		for until := time.Now().Add(100 * time.Millisecond); time.Now().Before(until); time.Sleep(time.Millisecond) {
			f.box.runtime.access.Lock()
			state := runtimeTailscaleRetirement(f, removal)
			f.box.runtime.access.Unlock()
			if state != "PENDING" || child.closed() {
				t.Fatalf("shared writer closed or reported %s with an older attachment still held", state)
			}
		}
		runtimeTailscaleRestartRequired(t, f, dnsChange(candidate("node")))
		lease.Release()
		lease = nil
		waitRetryState(t, f.box.runtime, func() bool { return runtimeTailscaleRetirement(f, removal) == "DRAINED" })
		if !child.closed() || !<-child.nativeWait {
			t.Fatal("DRAINED did not follow the shared child's original native handoff")
		}
		runtimeTailscaleApply(t, f, dnsChange(candidate("node")))
	})
}

func checkRuntimeTailscaleReAdd(t *testing.T, f *runtimeTestFixture, children *runtimeTailscaleChildFixture, candidate func(...string) []byte, native bool) {
	t.Helper()
	children.holdAbort = true
	runtimeTailscaleApply(t, f, candidate("node"))
	first := children.registration(t, 0)
	if !first.constructed || first.closed() {
		t.Fatal("hot-added Tailscale child did not commit a live physical writer")
	}
	waitPhysical := runtimeTailscaleLogicalEndpoint(t, f, "node").RuntimePhysicalRetirement()

	removal := runtimeTailscaleApply(t, f, candidate())
	runtimeTestWait(t, first.abortEnter, "retired Tailscale physical close")
	if first.closed() {
		t.Fatal("held physical close already reported CloseDone")
	}
	f.box.runtime.access.Lock()
	pending := runtimeTailscaleRetirement(f, removal)
	f.box.runtime.access.Unlock()
	if pending != "PENDING" {
		t.Fatalf("held retirement reported %q", pending)
	}
	runtimeTailscaleRestartRequired(t, f, candidate("node"))
	checked, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitPhysical(checked); !errors.Is(err, context.Canceled) {
		t.Fatalf("held physical owner was already reported as closed: %v", err)
	}

	first.open()
	if native {
		select {
		case retiring := <-first.nativeWait:
			if !retiring || !first.closed() {
				t.Fatal("hot deletion did not wait for the original native handoff after physical close")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("native handoff did not start")
		}
	}
	waitRetryState(t, f.box.runtime, func() bool { return runtimeTailscaleRetirement(f, removal) == "DRAINED" })
	if !first.closed() || first.request.CloseResult() != nil {
		t.Fatal("DRAINED before the retired physical writer closed cleanly")
	}
	if err := waitPhysical(context.Background()); err != nil {
		t.Fatal(err)
	}
	runtimeTailscaleApply(t, f, candidate("node"))
	second := children.registration(t, 1)
	if second.request.StateDirectory != first.request.StateDirectory || second.closed() {
		t.Fatal("re-added writer did not reuse the same directory")
	}
}

func TestRuntimeTailscaleReAddSameDirectoryAfterFailedCloseAlwaysRestarts(t *testing.T) {
	f, children, candidate := newRuntimeTailscaleHotFixture(t, true)
	children.abortErr = errors.New("controlled physical close failure")
	runtimeTailscaleApply(t, f, candidate("node"))
	first := children.registration(t, 0)

	removal := runtimeTailscaleApply(t, f, candidate())
	waitRetryState(t, f.box.runtime, func() bool { return runtimeTailscaleRetirement(f, removal) == "UNKNOWN" })
	if !first.closed() || first.request.CloseResult() == nil {
		t.Fatal("failed physical close was not sticky on the child")
	}
	runtimeTailscaleRestartRequired(t, f, candidate("node"))
	// A later committed apply re-prunes the catalog; the failed writer stays charged.
	children.abortErr = nil
	runtimeTailscaleApply(t, f, candidate("other"))
	runtimeTailscaleRestartRequired(t, f, candidate("other", "node"))
	runtimeTailscaleRestartRequired(t, f, candidate("node"))
	f.box.runtime.access.Lock()
	state := runtimeTailscaleRetirement(f, removal)
	f.box.runtime.access.Unlock()
	if state != "UNKNOWN" {
		t.Fatalf("failed retirement later reported %q", state)
	}
	// The failed writer stays quarantined with its stable base lease, so the
	// shutdown worker may never drain. Stop still returns an explicit
	// cleanup-unconfirmed result within its observation bound.
	started := time.Now()
	err := f.box.closeRuntimeResources()
	if elapsed := time.Since(started); err == nil || !errors.Is(err, errRuntimeCleanupIncomplete) || elapsed > C.StopTimeout+2*time.Second {
		t.Fatalf("stop after a failed Tailscale close returned %v after %v", err, elapsed)
	}
}

// A clean compensating close settles ABORTED_UNAPPLIED only after the child's
// CloseDone. A failed close is a real compensation failure: it is reported and
// the receipt stays charged in ABORTING_UNAPPLIED, never ABORTED_UNAPPLIED.
func TestRuntimeTailscaleAbortedReceiptFollowsChildCloseDone(t *testing.T) {
	for _, test := range []struct {
		name                  string
		prepare, built, abort error
		state                 string
		codes                 []string
	}{
		{name: "prepare", prepare: errors.New("controlled child preparation failure"), state: "ABORTED_UNAPPLIED", codes: []string{"PREPARATION_FAILED"}},
		{name: "constructed", built: errors.New("controlled child construction commit failure"), state: "ABORTED_UNAPPLIED", codes: []string{"PREPARATION_FAILED"}},
		{name: "failed close", prepare: errors.New("controlled child preparation failure"), abort: errors.New("controlled physical close failure"), state: "ABORTING_UNAPPLIED", codes: []string{"PREPARATION_FAILED", "COMPENSATION_INCOMPLETE"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, children, candidate := newRuntimeTailscaleHotFixture(t, test.abort != nil)
			children.holdAbort = true
			children.prepareErr, children.constructedErr, children.abortErr = test.prepare, test.built, test.abort
			before := f.identity()
			_, request := f.plan(t, candidate("node"))
			result := runtimeTestApplyAsync(f, context.Background(), request)
			child := children.registration(t, 0)
			runtimeTestWait(t, child.abortEnter, "failed Tailscale child physical close")
			terminal := func() string {
				record := f.box.runtime.plans[request.TransactionID]
				if record == nil || record.operation == nil || record.inFlight {
					return ""
				}
				switch record.operation.State {
				case "ABORTED_UNAPPLIED", "ABORTED_DEGRADED":
					return record.operation.State
				}
				return ""
			}
			f.box.runtime.access.Lock()
			early := terminal()
			f.box.runtime.access.Unlock()
			if early != "" || child.closed() {
				t.Fatalf("abort receipt %q or CloseDone completed while the child close was held", early)
			}
			child.open()
			operation := runtimeTestReceiveApply(t, result)
			if operation.Active != before || strings.HasPrefix(operation.State, "COMMITTED") {
				t.Fatalf("failed child changed the active graph: %+v", operation)
			}
			if test.abort == nil {
				waitRetryState(t, f.box.runtime, func() bool { return terminal() != "" })
			} else {
				// The failed close is sticky on the candidate's resource owner, so the
				// abort observer keeps the record charged instead of settling it.
				var owner *runtimeResource
				f.box.runtime.access.Lock()
				for _, resource := range f.box.runtime.catalog {
					for _, component := range resource.components {
						if component.endpoint != nil && component.endpoint.Tag() == "node" {
							owner = resource
						}
					}
				}
				f.box.runtime.access.Unlock()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := owner.owner.WaitClosed(ctx)
				cancel()
				if err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("failed candidate close was not sticky on its resource owner: %v", err)
				}
			}
			if !child.closed() || (child.request.CloseResult() == nil) != (test.abort == nil) {
				t.Fatal("terminal abort receipt was reported before the child CloseDone closed with its result")
			}
			f.box.runtime.access.Lock()
			record := f.box.runtime.plans[request.TransactionID]
			state, inFlight, reported := record.operation.State, record.inFlight, record.operation.Errors
			f.box.runtime.access.Unlock()
			codes := make([]string, 0, len(reported))
			for _, problem := range reported {
				codes = append(codes, problem.Code)
			}
			if state != test.state || inFlight != (test.abort != nil) || !slices.Equal(codes, test.codes) {
				t.Fatalf("failed Tailscale addition settled as %q %+v", state, reported)
			}
			if f.identity() != before {
				t.Fatal("aborted Tailscale child changed the active identity")
			}
		})
	}
}

func runtimeTailscaleLogicalEndpoint(t *testing.T, f *runtimeTestFixture, tag string) *protocolTS.Endpoint {
	t.Helper()
	f.box.runtime.access.Lock()
	defer f.box.runtime.access.Unlock()
	for _, value := range runtimeTailscaleParticipants(f.box.runtime.resources) {
		if value.Tag() == tag {
			return value
		}
	}
	t.Fatalf("missing active Tailscale endpoint %q", tag)
	return nil
}

func runtimeTailscaleStackDetached(child *protocolTS.Endpoint, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return child.WaitDetached(ctx)
}

func TestRuntimeTailscaleDrainedRetirementEndsPhysicalStoreDirectoryAndStack(t *testing.T) {
	f, children, candidate := newRuntimeTailscaleHotFixture(t, false)
	runtimeTailscaleApply(t, f, candidate("node"))
	registration := children.registration(t, 0)
	child, _ := runtimeTailscaleLogicalEndpoint(t, f, "node").NATIdentity().(*protocolTS.Endpoint)
	if child == nil {
		t.Fatal("committed logical endpoint has no physical child")
	}
	stores, directories := registration.request.StoreScopes(), registration.request.DirectoryScopes()
	if len(stores) != 1 || stores[0].WriterState == "SealedDrained" || len(directories) != 1 || directories[0].WriterState == "SealedDrained" {
		t.Fatalf("live child already reported terminal evidence: %+v %+v", stores, directories)
	}
	if err := child.WithDirectoryAccess(func() error { return nil }); err != nil {
		t.Fatalf("live child directory scope refused access: %v", err)
	}
	// A live stack refuses the detach observation until its lifecycle closes.
	if runtimeTailscaleStackDetached(child, 50*time.Millisecond) == nil {
		t.Fatal("live child network stack already reported detached")
	}

	removal := runtimeTailscaleApply(t, f, candidate())
	waitRetryState(t, f.box.runtime, func() bool { return runtimeTailscaleRetirement(f, removal) == "DRAINED" })
	if !registration.closed() || registration.request.CloseResult() != nil {
		t.Fatal("DRAINED before the physical close completed cleanly")
	}
	stores = registration.request.StoreScopes()
	if len(stores) != 1 || stores[0].WriterState != "SealedDrained" {
		t.Fatalf("DRAINED left the state store writer open: %+v", stores)
	}
	// Without a native-managed directory domain (desktop Linux here) the census
	// row stays Unknown by design; the scope itself must refuse new access.
	if err := child.WithDirectoryAccess(func() error { return nil }); err == nil {
		t.Fatal("DRAINED left the directory scope open")
	}
	if err := runtimeTailscaleStackDetached(child, time.Second); err != nil {
		t.Fatalf("DRAINED left the network stack attached: %v", err)
	}
}

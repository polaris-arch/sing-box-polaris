//go:build with_tailscale

package tailscale

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	runtimeTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/tailscale/net/tsaddr"
	"github.com/sagernet/tailscale/tsnet"
)

type runtimeDirectoryTestManager struct {
	filemanager.Manager
	directory string
}

func (m runtimeDirectoryTestManager) ConfigurationDirectoryPath(path string) string {
	if path == "" {
		path = "."
	}
	return m.BasePath(path)
}

func (m runtimeDirectoryTestManager) BasePath(path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(m.directory, path)
}

func TestRuntimePhysicalDirectoriesExpandedEmptyUsesResourceDirectory(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("POLARIS_DIRECTORY_TEST_EMPTY", "")
	ctx := service.ContextWith[filemanager.Manager](context.Background(), runtimeDirectoryTestManager{directory: directory})
	options := option.TailscaleEndpointOptions{
		StateDirectory:    "$POLARIS_DIRECTORY_TEST_EMPTY",
		TaildropDirectory: "$POLARIS_DIRECTORY_TEST_EMPTY",
	}
	state, taildrop, err := RuntimePhysicalDirectories(ctx, options)
	if err != nil || state != directory || taildrop != directory {
		t.Fatalf("directories = %q, %q, %v; want %q", state, taildrop, err, directory)
	}
	if actual := expandedDirectoryBasePath(ctx, options.StateDirectory); actual != directory {
		t.Fatalf("constructor directory = %q; want %q", actual, directory)
	}
	if actual := expandedDirectoryBasePath(context.Background(), options.StateDirectory); actual != "" {
		t.Fatalf("unset resource directory changed expanded empty path: %q", actual)
	}
}

type runtimeBindingTestSource struct {
	sequence uint64
	roots    atomic.Int32
}

func (s *runtimeBindingTestSource) ID() adapter.RuntimeResourceID {
	return adapter.RuntimeResourceID{Incarnation: "shared-ts", Sequence: s.sequence}
}

func (s *runtimeBindingTestSource) Acquire() (adapter.RuntimeResourceLease, error) {
	s.roots.Add(1)
	return nil, errors.New("internal binding must not acquire its logical resource")
}

func (s *runtimeBindingTestSource) RetainCapturedResource(adapter.RuntimeResourceID) (adapter.RuntimeResourceLease, error) {
	return nil, net.ErrClosed
}

func newRuntimeBindingFixture(t *testing.T, sequence uint64) *runtimeEndpointBinding {
	t.Helper()
	source := &runtimeBindingTestSource{sequence: sequence}
	scope := adapter.NewScope(context.Background(), nil)
	ctx := adapter.ContextWithConstructionScope(adapter.ContextWithRuntimeResourceSource(scope.Context(), source), scope)
	callbacks := outbound.NewRuntimeIOFence(nil)
	begin, err := outbound.RegisterRuntimeOwnedFence(ctx, callbacks)
	if err != nil {
		t.Fatal(err)
	}
	return &runtimeEndpointBinding{source: source, scope: scope, ctx: ctx, callbacks: callbacks, begin: begin, roots: true, quiescent: make(chan struct{}), closeDone: make(chan struct{})}
}

func TestSharedBindingRetirementPreservesContinuation(t *testing.T) {
	b := newRuntimeBindingFixture(t, 1)
	old, release, err := b.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b.retireRoot()
	if _, _, err = b.acquire(context.Background()); err == nil {
		t.Fatal("retired binding admitted fresh root")
	}
	continued, releaseContinuation, err := b.acquire(old)
	if err != nil {
		t.Fatalf("old continuation lost at retirement: %v", err)
	}
	_ = continued
	release()
	select {
	case <-b.quiescent:
		t.Fatal("binding completed while original continuation remained")
	default:
	}
	releaseContinuation()
	<-b.quiescent
	if err = b.closeAndWait(); err != nil {
		t.Fatal(err)
	}
	if b.source.(*runtimeBindingTestSource).roots.Load() != 0 {
		t.Fatal("binding acquired logical self lease")
	}
}

func TestRetainedFlowCanReplyAfterVerdictRelease(t *testing.T) {
	b := newRuntimeBindingFixture(t, 1)
	b.physical = &runtimeEndpointPhysical{ctx: t.Context()}
	owned, release, err := b.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	verdict := &runtimeBindingFlow{binding: b, owned: owned, release: release}
	flow, err := verdict.Retain()
	verdict.Release()
	if err != nil {
		t.Fatal(err)
	}
	b.retireRoot()
	reply, err := flow.Retain()
	flow.Release()
	if err != nil {
		t.Fatalf("retained TUN flow lost its return path: %v", err)
	}
	reply.Release()
	if err := b.closeAndWait(); err != nil {
		t.Fatal(err)
	}
}

func TestReleasedBindingCannotFallbackToPublishedGeneration(t *testing.T) {
	old, next := newRuntimeBindingFixture(t, 1), newRuntimeBindingFixture(t, 2)
	ctx := t.Context()
	p := &runtimeEndpointPhysical{ctx: ctx, attachments: map[*runtimeEndpointBinding]struct{}{old: {}, next: {}}, active: old}
	old.physical = p
	next.physical = p
	inherited, release, err := old.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release()
	p.active = next
	if _, _, _, err = p.bindingContext(inherited, false); err == nil {
		t.Fatal("released old capability fell through to current generation")
	}
	if err = old.closeAndWait(); err != nil {
		t.Fatal(err)
	}
	if err = next.closeAndWait(); err != nil {
		t.Fatal(err)
	}
}

func newRuntimePhysicalFixture() *runtimeEndpointPhysical {
	ctx, cancel := context.WithCancel(context.Background())
	return &runtimeEndpointPhysical{ctx: ctx, cancel: cancel, scope: adapter.NewScope(ctx, nil), callbacks: outbound.NewRuntimeIOFence(nil), carriers: outbound.NewRuntimeIOFenceSet(), attachments: make(map[*runtimeEndpointBinding]struct{}), constructionDone: make(chan struct{}), closeDone: make(chan struct{})}
}

type nativeCloseWaiterFixture struct {
	adapter.RuntimeTailscaleChildRegistration
	wait func() error
}

func (nativeCloseWaiterFixture) Abort() error { return nil }
func (f nativeCloseWaiterFixture) WaitOriginalNativeClose(_ bool) error {
	return f.wait()
}

func TestRuntimeTailscalePhysicalCloseJoinsOptInAfterOriginalCompletion(t *testing.T) {
	p := newRuntimePhysicalFixture()
	p.nativeWriter = &adapter.RuntimeTailscaleDirectories{}
	closeDoneObserved, acknowledge := make(chan bool, 1), make(chan struct{})
	defer close(acknowledge)
	wantErr := errors.New("fixture original native release unknown")
	p.registration = nativeCloseWaiterFixture{wait: func() error {
		select {
		case <-p.closeDone:
			closeDoneObserved <- p.closeResult() == nil
		default:
			closeDoneObserved <- false
		}
		<-acknowledge
		return wantErr
	}}
	result := make(chan error, 1)
	go func() { result <- p.close() }()
	select {
	case complete := <-closeDoneObserved:
		if !complete {
			t.Fatal("native host joined before the actual physical Close was observable")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("original physical Close did not reach native handoff")
	}
	select {
	case <-result:
		t.Fatal("physical Close returned before the opt-in handoff acknowledged")
	default:
	}
	acknowledge <- struct{}{}
	select {
	case err := <-result:
		if !errors.Is(err, wantErr) || !runtimeTLS.IsRuntimeCleanupIncomplete(err) {
			t.Fatalf("native handoff uncertainty was erased: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("physical Close did not finish after native handoff")
	}
}

func TestCandidateAbortDoesNotCloseSharedPhysical(t *testing.T) {
	p := newRuntimePhysicalFixture()
	old, next := newRuntimeBindingFixture(t, 1), newRuntimeBindingFixture(t, 2)
	if err := p.attach(old); err != nil {
		t.Fatal(err)
	}
	if err := p.attach(next); err != nil {
		t.Fatal(err)
	}
	p.active = old
	if err := p.detach(next); err != nil {
		t.Fatal(err)
	}
	if p.active != old || p.ctx.Err() != nil {
		t.Fatal("candidate abort changed active physical owner")
	}
	if err := next.closeAndWait(); err != nil {
		t.Fatal(err)
	}
	if err := p.detach(old); err != nil {
		t.Fatal(err)
	}
	if err := old.closeAndWait(); err != nil {
		t.Fatal(err)
	}
	late := newRuntimeBindingFixture(t, 3)
	if err := p.attach(late); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("last-detached owner resurrected: %v", err)
	}
	if err := late.closeAndWait(); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeAdvertiseRoutesNativePrefsAndRollback(t *testing.T) {
	server := &tsnet.Server{Dir: t.TempDir(), Hostname: "route-prefs", ControlURL: "http://127.0.0.1:1"}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	backend := server.ExportLocalBackend()
	child := &Endpoint{server: server, advertiseExitNode: true}
	child.localBackend.Store(backend)
	if err := child.editPrefs(false); err != nil {
		t.Fatal(err)
	}
	physical := &runtimeEndpointPhysical{child: child, attachments: make(map[*runtimeEndpointBinding]struct{})}
	prepared := make(chan struct{})
	close(prepared)
	bind := func(options option.TailscaleEndpointOptions) *Endpoint {
		t.Helper()
		endpoint := &Endpoint{runtime: &runtimeEndpointState{physical: physical, options: options, operation: &runtimeEndpointOperation{done: prepared}}}
		endpoint.runtime.binding = &runtimeEndpointBinding{logical: endpoint}
		if err := physical.attach(endpoint.runtime.binding); err != nil {
			t.Fatal(err)
		}
		return endpoint
	}
	assertPrefs := func(options option.TailscaleEndpointOptions) {
		t.Helper()
		prefs := backend.Prefs()
		want := slices.Concat(options.AdvertiseRoutes, tsaddr.ExitRoutes())
		if actual := prefs.AdvertiseRoutes().AsSlice(); prefs.RouteAll() != options.AcceptRoutes || !slices.Equal(actual, want) {
			t.Fatalf("native route preferences = %v, %v; want %v, %v", prefs.RouteAll(), actual, options.AcceptRoutes, want)
		}
	}
	base := option.TailscaleEndpointOptions{AdvertiseExitNode: true}
	old := bind(base)
	physical.active = old.runtime.binding
	changed := base
	changed.AcceptRoutes = true
	changed.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("10.55.0.0/16"), netip.MustParsePrefix("fd00:55::/48")}
	next := bind(changed)
	publication, err := PrepareRuntimeEndpointPublication([]*Endpoint{next})
	if err != nil {
		t.Fatal(err)
	}
	assertPrefs(changed)
	if err := publication.RestoreRoutes(); err != nil {
		t.Fatal(err)
	}
	assertPrefs(base)
	if physical.active != old.runtime.binding {
		t.Fatal("abort changed the active writer binding")
	}
	if err := physical.detach(next.runtime.binding); err != nil {
		t.Fatal(err)
	}
	next = bind(changed)
	publication, err = PrepareRuntimeEndpointPublication([]*Endpoint{next})
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	if err := physical.detach(old.runtime.binding); err != nil {
		t.Fatal(err)
	}
	// Refreshing the shared child's bootstrap preferences uses its new values.
	if err := child.editPrefs(false); err != nil {
		t.Fatal(err)
	}
	assertPrefs(changed)
}

func TestRuntimeRejectsInvalidAdvertisedSubnets(t *testing.T) {
	for _, route := range []netip.Prefix{{}, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"), netip.MustParsePrefix("10.0.0.1/24")} {
		ctx := adapter.ContextWithRuntimePreparation(t.Context())
		ctx = adapter.ContextWithRuntimeResourceSource(ctx, &runtimeBindingTestSource{sequence: 1})
		_, err := NewEndpoint(ctx, nil, nil, "test", option.TailscaleEndpointOptions{AdvertiseRoutes: []netip.Prefix{route}})
		if err == nil || !strings.Contains(err.Error(), "advertise_routes") {
			t.Errorf("invalid advertised route %v: %v", route, err)
		}
	}
}

func TestBindingCarrierWaitsActualCloseAndMethodReturn(t *testing.T) {
	b := newRuntimeBindingFixture(t, 1)
	_, release, err := b.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	closeEntered, closeReturn := make(chan struct{}), make(chan struct{})
	fence := outbound.NewRuntimeIOFence(func() error { close(closeEntered); <-closeReturn; return nil })
	methodLeave, err := fence.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	b.holdCarrier(fence, release)
	b.retireRoot()
	go func() { _ = fence.Close() }()
	<-closeEntered
	select {
	case <-b.quiescent:
		t.Fatal("binding completed before original Close returned")
	default:
	}
	close(closeReturn)
	select {
	case <-b.quiescent:
		t.Fatal("binding completed before admitted method returned")
	default:
	}
	methodLeave()
	<-b.quiescent
	if err = b.closeAndWait(); err != nil {
		t.Fatal(err)
	}
}

func TestNestedGenericContinuationPinsBindingFence(t *testing.T) {
	b := newRuntimeBindingFixture(t, 1)
	owned, release, err := b.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nested, releaseNested, err := adapter.AcquireRuntimeOperation(owned, b.source)
	if err != nil {
		t.Fatal(err)
	}
	release()
	b.retireRoot()
	// This is a generic adapter Fork, not another binding.acquire invocation.
	continuation, releaseContinuation, err := adapter.AcquireRuntimeOperation(nested, b.source)
	if err != nil {
		t.Fatalf("generic old continuation lost: %v", err)
	}
	_ = continuation
	releaseNested()
	select {
	case <-b.quiescent:
		t.Fatal("binding ignored nested generic continuation")
	default:
	}
	releaseContinuation()
	<-b.quiescent
	if err = b.closeAndWait(); err != nil {
		t.Fatal(err)
	}
}

// The LocalClient callback and normal endpoint dialer share this exact custody
// path, while each still invokes its own original connection factory.
func TestBindingCustomDialRetainsExactGeneration(t *testing.T) {
	p := newRuntimePhysicalFixture()
	defer p.cancel()
	b := newRuntimeBindingFixture(t, 1)
	b.physical = p
	raw, peer := net.Pipe()
	defer peer.Close()
	conn, err := b.dialWith(context.Background(), func(ctx context.Context) (net.Conn, error) {
		if _, ok := adapter.RuntimeResourceLeaseFromContext(ctx, b.source.ID()); !ok {
			t.Fatal("original dial lost binding custody")
		}
		return raw, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.retireRoot()
	select {
	case <-b.quiescent:
		t.Fatal("live local carrier lost generation")
	default:
	}
	if _, err = b.dialWith(context.Background(), func(context.Context) (net.Conn, error) {
		t.Fatal("retired root invoked original dial")
		return nil, nil
	}); err == nil {
		t.Fatal("retired root accepted")
	}
	if err = conn.Close(); err != nil && !errors.Is(err, outbound.ErrRuntimeClosePending) {
		t.Fatal(err)
	}
	if err = b.closeAndWait(); err != nil {
		t.Fatal(err)
	}
	p.carriers.Stop()
	if err = p.carriers.Wait(); err != nil {
		t.Fatal(err)
	}
	if b.source.(*runtimeBindingTestSource).roots.Load() != 0 {
		t.Fatal("local carrier self-pinned logical source")
	}
}

func TestRuntimeReferenceWaitsForPendingResumeTail(t *testing.T) {
	endpoint := &Endpoint{resumeDone: make(chan struct{})}
	pending := endpoint.resumeDone
	returned := make(chan struct{})
	go func() { endpoint.waitRuntimeResumeCompletion(); close(returned) }()
	select {
	case <-returned:
		t.Fatal("pending native resume tail was not joined")
	default:
	}
	// Completion must be able to take the same lock; the join cannot hold it.
	endpoint.suspendAccess.Lock()
	endpoint.resumeDone = nil
	endpoint.suspendAccess.Unlock()
	close(pending)
	<-returned
	endpoint.waitRuntimeResumeCompletion()
}

type runtimeResumeTestLogger struct {
	log.ContextLogger
	entered chan struct{}
}

func (l *runtimeResumeTestLogger) Error(...any) { close(l.entered) }

func TestRuntimeReferenceCanceledResumeJoinsNativeTail(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	logged := make(chan struct{})
	child := &Endpoint{ctx: ctx, logger: &runtimeResumeTestLogger{entered: logged}, resumeDone: make(chan struct{})}
	child.suspended.Store(true)
	pending := child.resumeDone
	physical := newRuntimePhysicalFixture()
	physical.child = child
	logical := &Endpoint{runtime: &runtimeEndpointState{physical: physical, binding: &runtimeEndpointBinding{}}}
	returned := make(chan struct{})
	go func() { logical.SetKeepIdleConnections(true); close(returned) }()
	<-logged // resume observed cancellation; its native completion is still pending.
	select {
	case <-returned:
		t.Fatal("canceled caller abandoned native resume tail")
	default:
	}
	child.suspendAccess.Lock()
	child.resumeDone = nil
	child.suspendAccess.Unlock()
	close(pending)
	<-returned
	physical.cancel()
}

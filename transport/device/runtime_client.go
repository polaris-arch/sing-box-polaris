package device

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// RuntimeClientPhysical is the endpoint around one native client and device.
type RuntimeClientPhysical interface {
	adapter.Lifecycle
	// WaitHandoff resumes an idle client and waits until its tunnel is ready.
	WaitHandoff(ctx context.Context) error
	// Connected reports whether the tunnel has an established session.
	Connected() bool
}

// RuntimeClient owns the native client, carriers and device of a prepared
// client endpoint, which embeds it. A nil RuntimeClient belongs to an endpoint
// outside a runtime graph: its admissions always succeed.
type RuntimeClient struct {
	Source    adapter.RuntimeResourceSource
	Scope     *adapter.Scope
	Logger    log.ContextLogger
	Callbacks *outbound.RuntimeIOFence

	physical     RuntimeClientPhysical
	construction context.Context
	ctx          context.Context
	cancel       context.CancelFunc
	carriers     *outbound.RuntimeIOFenceSet
	begin        func(context.Context) (context.Context, func(), error)
	gate         atomic.Bool
	ingress      atomic.Bool
	replaced     atomic.Bool
	mu           sync.Mutex
	staged       bool
	stageDone    chan struct{}
	stageErr     error
	closing      bool
	closeOnce    sync.Once
	closeDone    chan struct{}
	closeErr     error
	nativeClose  func() error
	handoff      *runtimeClientHandoff
}

// The published endpoint and its DNS transport belong to a graph resource.
// A native client itself cannot be started again after its carrier is joined.
// Compensation constructs a new client under the original resource.
type runtimeClientHandoff struct {
	open   func(context.Context) (*RuntimeClient, error)
	active atomic.Pointer[RuntimeClient]
	mu     sync.Mutex
	scope  *adapter.Scope
	closed bool
}

// NewRuntimeClient returns nil outside a runtime preparation.
func NewRuntimeClient(ctx context.Context, logger log.ContextLogger, physical RuntimeClientPhysical) (*RuntimeClient, error) {
	if !adapter.IsRuntimePreparation(ctx) {
		return nil, nil
	}
	source, ok := adapter.RuntimeResourceSourceFromContext(ctx)
	if !ok {
		return nil, errors.New("endpoint runtime owner missing")
	}
	r := &RuntimeClient{
		Source:       source,
		Callbacks:    outbound.NewRuntimeIOFence(nil),
		physical:     physical,
		construction: ctx,
		carriers:     outbound.NewRuntimeIOFenceSet(),
		closeDone:    make(chan struct{}),
	}
	r.ctx, r.cancel = context.WithCancel(ctx)
	r.Logger = outbound.WrapRuntimeLogger(logger, r.Callbacks)
	r.Scope = adapter.NewScope(r.ctx, r.Logger)
	var err error
	r.begin, err = outbound.RegisterRuntimeOwnedFence(ctx, r.Callbacks)
	if err != nil {
		r.cancel()
		return nil, err
	}
	if err := adapter.DeferConstructionCleanup(ctx, r.close); err != nil {
		return nil, err
	}
	r.mu.Lock()
	closed := r.closing
	r.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	return r, adapter.ConstructionScopeErr(ctx)
}

// EnableHandoff lets a runtime edit stop this client and, if the edit fails,
// restore the endpoint with a client constructed by open.
func (r *RuntimeClient) EnableHandoff(open func(context.Context) (*RuntimeClient, error)) error {
	r.handoff = &runtimeClientHandoff{open: open}
	return adapter.DeferConstructionCleanup(r.construction, r.RuntimeCloseAndWait)
}

func (r *RuntimeClient) InstallNative(closeNative func() error) error {
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		err := closeNative()
		if err != nil {
			return tls.NewRuntimeCleanupError(err)
		}
		return net.ErrClosed
	}
	r.nativeClose = closeNative
	r.mu.Unlock()
	return nil
}

// StopCarriers starts closing every carrier of the native client.
func (r *RuntimeClient) StopCarriers() { r.carriers.Stop() }

func (r *RuntimeClient) close() error {
	r.closeOnce.Do(func() {
		r.closeErr = tls.NewRuntimeCleanupError(errors.New("endpoint cleanup did not complete"))
		defer close(r.closeDone)
		r.mu.Lock()
		r.closing = true
		done := r.stageDone
		r.mu.Unlock()
		r.gate.Store(false)
		r.ingress.Store(false)
		r.cancel()
		_ = r.Callbacks.Close()
		if done != nil {
			<-done
		}
		var nativeErr error
		if r.nativeClose != nil {
			nativeErr = r.nativeClose()
		}
		r.StopCarriers()
		callbackErr := r.Callbacks.Wait()
		scopeErr := r.Scope.Close()
		r.closeErr = errors.Join(tls.RuntimeTLSCloseResult(nativeErr, r.carriers.Wait()), callbackErr, scopeErr)
		if tls.IsRuntimeCleanupIncomplete(r.stageErr) {
			r.closeErr = errors.Join(r.closeErr, r.stageErr)
		}
		if r.closeErr != nil {
			r.closeErr = tls.NewRuntimeCleanupError(r.closeErr)
		}
	})
	<-r.closeDone
	return r.closeErr
}

func (r *RuntimeClient) active() *RuntimeClient {
	if r != nil && r.handoff != nil {
		if active := r.handoff.active.Load(); active != nil {
			return active
		}
	}
	return r
}

// RestoredPhysical returns the endpoint that replaced the original physical
// client, or nil.
func (r *RuntimeClient) RestoredPhysical() RuntimeClientPhysical {
	if active := r.active(); active != r {
		return active.physical
	}
	return nil
}

// LifetimeContext ends when the endpoint closes. A suspended endpoint keeps
// it, because a restored client continues the same endpoint.
func (r *RuntimeClient) LifetimeContext() context.Context {
	if r.handoff != nil {
		return r.construction
	}
	return r.ctx
}

func (r *RuntimeClient) RuntimeValidate() error {
	if r == nil {
		return errors.New("endpoint lacks prepared runtime ownership")
	}
	return nil
}

func (r *RuntimeClient) RuntimeResourceID() adapter.RuntimeResourceID {
	if r == nil {
		return adapter.RuntimeResourceID{}
	}
	return r.Source.ID()
}

func (r *RuntimeClient) PrepareRuntime(adapter.StartStage, *adapter.Scope) error {
	return r.RuntimeValidate()
}

func (r *RuntimeClient) RuntimeReservePhysical(context.Context) error {
	if err := r.RuntimeValidate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing {
		return net.ErrClosed
	}
	return nil
}

func (r *RuntimeClient) RuntimeReleasePhysicalReservation(context.Context) error {
	return r.RuntimeValidate()
}

func (r *RuntimeClient) RuntimeStagePhysical(ctx context.Context) error {
	if err := r.RuntimeValidate(); err != nil {
		return err
	}
	r.mu.Lock()
	if r.closing || r.stageDone != nil {
		r.mu.Unlock()
		return errors.New("endpoint stage unavailable")
	}
	r.stageDone = make(chan struct{})
	done := r.stageDone
	r.mu.Unlock()
	go func() {
		r.stageErr = tls.NewRuntimeCleanupError(errors.New("endpoint stage did not complete"))
		defer func() {
			if recover() != nil {
				r.stageErr = tls.NewRuntimeCleanupError(errors.New("endpoint stage panicked; owner retained"))
			}
			close(done)
		}()
		for _, stage := range adapter.ListStartStages {
			if err := r.Scope.Start("prepared endpoint", r.physical, stage); err != nil {
				r.stageErr = err
				return
			}
		}
		r.staged = true
		r.stageErr = nil
	}()
	select {
	case <-done:
		return r.stageErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *RuntimeClient) RuntimePreparePublication() (func(), error) {
	if err := r.RuntimeValidate(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	done, closing := r.stageDone, r.closing
	r.mu.Unlock()
	if closing || done == nil {
		return nil, net.ErrClosed
	}
	select {
	case <-done:
	default:
		return nil, errors.New("endpoint stage still running")
	}
	if r.stageErr != nil {
		return nil, r.stageErr
	}
	if !r.staged {
		return nil, errors.New("endpoint not staged")
	}
	return func() { r.gate.Store(true); r.ingress.Store(true) }, nil
}

func (r *RuntimeClient) RuntimeStop() {
	if active := r.active(); active != nil {
		active.ingress.Store(false)
		active.replaced.Store(true)
		active.CloseReplaced()
	}
}

// CloseReplaced closes a replaced client, and the flows it still carries, once
// its session has ended. A server that admits one session per identity would
// otherwise drop the new client each time the replaced one reconnects.
func (r *RuntimeClient) CloseReplaced() {
	if r != nil && r.replaced.Load() && !r.physical.Connected() {
		go r.close()
	}
}

func (r *RuntimeClient) watchCarrier(fence *outbound.RuntimeIOFence) {
	_ = fence.Wait()
	r.CloseReplaced()
}

func (r *RuntimeClient) RuntimeCloseAndWait() error {
	if r == nil {
		return errors.New("endpoint runtime owner missing")
	}
	if h := r.handoff; h != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.closed = true
		if h.scope != nil {
			return h.scope.Close()
		}
	}
	return r.close()
}

func (r *RuntimeClient) RuntimeCanHandoffSystem() bool {
	return r != nil && r.handoff != nil
}

// The forward dispatcher attaches its return path to the physical device
// behind this logical port. Retiring that attachment with the physical client
// lets the next flow attach to the restored device.
func (r *RuntimeClient) RuntimePortRetiring() <-chan struct{} {
	active := r.active()
	if active == nil {
		return nil
	}
	return active.ctx.Done()
}

func (r *RuntimeClient) RuntimeWaitHandoff(ctx context.Context) error {
	return r.active().physical.WaitHandoff(ctx)
}

// The plan admits only endpoints with a handoff owner.
func (r *RuntimeClient) RuntimeSuspendPhysical(ctx context.Context) error {
	r.handoff.mu.Lock()
	defer r.handoff.mu.Unlock()
	return r.joinPhysical(ctx)
}

func (r *RuntimeClient) joinPhysical(ctx context.Context) error {
	active := r.active()
	go active.close()
	select {
	case <-active.closeDone:
		if active.closeErr != nil || r.handoff.scope == nil {
			return active.closeErr
		}
		return r.handoff.scope.Close()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *RuntimeClient) RuntimeRestorePhysical(ctx context.Context) error {
	h := r.handoff
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	// A timed-out suspend may still own the native device and carrier.
	if err := r.joinPhysical(ctx); err != nil {
		return err
	}

	scope := adapter.NewScope(r.construction, r.Logger)
	active, err := h.open(adapter.ContextWithConstructionScope(scope.Context(), scope))
	if err != nil {
		return errors.Join(err, scope.Close())
	}
	h.scope = scope
	h.active.Store(active)
	if err = active.RuntimeStagePhysical(ctx); err != nil {
		return errors.Join(err, scope.Close())
	}
	// The restored client keeps reconnecting to a server that is down.
	waitErr := r.RuntimeWaitHandoff(ctx)
	publish, err := active.RuntimePreparePublication()
	if err != nil {
		return errors.Join(waitErr, err, scope.Close())
	}
	publish()
	return waitErr
}

// Acquire admits a call into the published client.
func (r *RuntimeClient) Acquire() (func(), error) {
	if r != nil && !r.gate.Load() {
		return nil, net.ErrClosed
	}
	return r.AcquireCallback()
}

// AcquireIngress admits a flow arriving from the tunnel.
func (r *RuntimeClient) AcquireIngress() (func(), error) {
	if r != nil && !r.ingress.Load() {
		return nil, net.ErrClosed
	}
	return r.AcquireCallback()
}

// AcquireCallback admits a callback of the native client or its device, which
// also run before publication.
func (r *RuntimeClient) AcquireCallback() (func(), error) {
	if r == nil {
		return func() {}, nil
	}
	return r.Callbacks.Acquire()
}

// BeginSession admits background work of the native client under the
// endpoint's own resource.
func (r *RuntimeClient) BeginSession(ctx context.Context) (context.Context, func(), error) {
	if r == nil {
		return ctx, func() {}, nil
	}
	ctx, release, err := r.begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	ctx, err = outbound.ContextForRuntimeOwnedSession(ctx, r.Source)
	if err != nil {
		release()
		return nil, nil, err
	}
	return ctx, release, nil
}

// WrapDialer registers every carrier of the native client, so that closing
// the endpoint joins them.
func (r *RuntimeClient) WrapDialer(base N.Dialer) N.Dialer {
	return &runtimeClientDialer{runtime: r, base: base}
}

type runtimeClientDialer struct {
	runtime *RuntimeClient
	base    N.Dialer
}

func (d *runtimeClientDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	r := d.runtime
	creation, err := r.carriers.Begin()
	if err != nil {
		return nil, err
	}
	defer creation.Done()
	ctx, release, err := r.BeginSession(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	raw, err := d.base.DialContext(ctx, network, destination)
	if raw == nil {
		return nil, err
	}
	wrapped, fence := outbound.WrapRuntimeOwnedConn(raw)
	registered := creation.Register(fence)
	if err != nil || registered != nil || r.ctx.Err() != nil {
		return nil, errors.Join(err, registered, r.ctx.Err(), fence.RuntimeCloseAndWait())
	}
	go r.watchCarrier(fence)
	return wrapped, nil
}

func (d *runtimeClientDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	r := d.runtime
	creation, err := r.carriers.Begin()
	if err != nil {
		return nil, err
	}
	defer creation.Done()
	ctx, release, err := r.BeginSession(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	raw, err := d.base.ListenPacket(ctx, destination)
	if raw == nil {
		return nil, err
	}
	wrapped, fence := outbound.WrapRuntimeOwnedPacketConn(raw)
	registered := creation.Register(fence)
	if err != nil || registered != nil || r.ctx.Err() != nil {
		return nil, errors.Join(err, registered, r.ctx.Err(), fence.RuntimeCloseAndWait())
	}
	go r.watchCarrier(fence)
	return wrapped, nil
}

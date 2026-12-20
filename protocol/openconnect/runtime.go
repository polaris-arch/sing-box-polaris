package openconnect

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type runtimeClientState struct {
	source      adapter.RuntimeResourceSource
	scope       *adapter.Scope
	ctx         context.Context
	cancel      context.CancelFunc
	callbacks   *outbound.RuntimeIOFence
	carriers    *outbound.RuntimeIOFenceSet
	carrierCtx  context.Context
	cancelIO    context.CancelFunc
	begin       func(context.Context) (context.Context, func(), error)
	gate        atomic.Bool
	ingress     atomic.Bool
	mu          sync.Mutex
	staged      bool
	stageDone   chan struct{}
	stageErr    error
	closing     bool
	closeOnce   sync.Once
	closeDone   chan struct{}
	closeErr    error
	nativeOnce  sync.Once
	nativeErr   error
	nativeClose func() error
	replaced    atomic.Bool
	connected   func() bool

	clientAccess sync.Mutex
	keepClient   bool
	suspended    bool
	portReleased atomic.Bool
}

func (e *endpointBase) initializeRuntime(ctx context.Context) error {
	if !adapter.IsRuntimePreparation(ctx) {
		return nil
	}
	source, ok := adapter.RuntimeResourceSourceFromContext(ctx)
	if !ok {
		return errors.New("endpoint runtime owner missing")
	}
	owned, cancel := context.WithCancel(ctx)
	r := &runtimeClientState{source: source, ctx: owned, cancel: cancel, callbacks: outbound.NewRuntimeIOFence(nil), closeDone: make(chan struct{}), keepClient: true}
	r.resetCarriers()
	e.runtime = r
	e.logger = outbound.WrapRuntimeLogger(e.logger, r.callbacks)
	r.scope = adapter.NewScope(owned, e.logger)
	var err error
	r.begin, err = outbound.RegisterRuntimeOwnedFence(ctx, r.callbacks)
	if err != nil {
		cancel()
		return err
	}
	if err := adapter.DeferConstructionCleanup(ctx, r.close); err != nil {
		return err
	}
	r.mu.Lock()
	closed := r.closing
	r.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	return adapter.ConstructionScopeErr(ctx)
}

func (r *runtimeClientState) installNative(closeNative func() error) error {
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

func (r *runtimeClientState) closeNative() error {
	r.nativeOnce.Do(func() {
		if r.nativeClose != nil {
			r.nativeErr = r.nativeClose()
		}
	})
	if r.nativeErr != nil {
		return tls.NewRuntimeCleanupError(r.nativeErr)
	}
	return nil
}

func (r *runtimeClientState) close() error {
	r.closeOnce.Do(func() {
		r.closeErr = tls.NewRuntimeCleanupError(errors.New("endpoint cleanup did not complete"))
		defer close(r.closeDone)
		r.mu.Lock()
		r.closing = true
		done := r.stageDone
		carriers := r.carriers
		r.mu.Unlock()
		r.gate.Store(false)
		r.ingress.Store(false)
		r.cancel()
		_ = r.callbacks.Close()
		carriers.Stop()
		if done != nil {
			<-done
		}
		nativeErr := r.closeNative()
		callbackErr := r.callbacks.Wait()
		r.closeErr = errors.Join(nativeErr, callbackErr, r.scope.Close(), carriers.Wait())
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

func (e *Endpoint) RuntimeValidate() error {
	if e.runtime == nil {
		return errors.New("endpoint lacks prepared runtime ownership")
	}
	return nil
}

func (e *Endpoint) RuntimeResourceID() adapter.RuntimeResourceID {
	if e.runtime == nil {
		return adapter.RuntimeResourceID{}
	}
	return e.runtime.source.ID()
}

func (e *Endpoint) PrepareRuntime(adapter.StartStage, *adapter.Scope) error {
	return e.RuntimeValidate()
}

func (e *Endpoint) RuntimeReservePhysical(context.Context) error {
	if err := e.RuntimeValidate(); err != nil {
		return err
	}
	e.runtime.mu.Lock()
	defer e.runtime.mu.Unlock()
	if e.runtime.closing {
		return net.ErrClosed
	}
	return nil
}

func (e *Endpoint) RuntimeReleasePhysicalReservation(context.Context) error {
	return e.RuntimeValidate()
}

func (e *Endpoint) RuntimeStagePhysical(ctx context.Context) error {
	if err := e.RuntimeValidate(); err != nil {
		return err
	}
	r := e.runtime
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
			if err := r.scope.Start("prepared endpoint", e, stage); err != nil {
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

func (e *Endpoint) RuntimePreparePublication() (func(), error) {
	if err := e.RuntimeValidate(); err != nil {
		return nil, err
	}
	r := e.runtime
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

func (e *Endpoint) RuntimeStop() {
	e = e.activePhysical()
	if e.runtime != nil {
		e.runtime.ingress.Store(false)
		e.runtime.replaced.Store(true)
		e.runtime.closeReplaced()
	}
}

// A server that limits the sessions of one user would otherwise drop the new
// client each time the replaced one signs in again.
func (r *runtimeClientState) closeReplaced() {
	if r.replaced.Load() && !r.connected() {
		go r.close()
	}
}

func (r *runtimeClientState) watchCarrier(fence *outbound.RuntimeIOFence) {
	_ = fence.Wait()
	r.closeReplaced()
}

func (e *Endpoint) RuntimeCloseAndWait() error {
	if e.runtime == nil {
		return errors.New("endpoint runtime owner missing")
	}
	if h := e.handoff; h != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.closed = true
		if h.scope != nil {
			return h.scope.Close()
		}
	}
	return e.runtime.close()
}

func (e *Endpoint) closeNativeClient() error {
	if e.runtime != nil {
		return e.runtime.closeNative()
	}
	return e.client.Close()
}

func (r *runtimeClientState) acquire() (func(), error) {
	if !r.gate.Load() {
		return nil, net.ErrClosed
	}
	return r.callbacks.Acquire()
}

func (r *runtimeClientState) wrapDialer(base N.Dialer) N.Dialer {
	return &runtimeClientDialer{runtime: r, base: base}
}

// The caller holds mu once the endpoint is in use.
func (r *runtimeClientState) resetCarriers() {
	r.carrierCtx, r.cancelIO = context.WithCancel(r.ctx)
	r.carriers = outbound.NewRuntimeIOFenceSet()
}

func (r *runtimeClientState) beginCarrier(ctx context.Context) (context.Context, *outbound.RuntimeIOCreation, func(), error) {
	r.mu.Lock()
	carriers, carrierCtx := r.carriers, r.carrierCtx
	r.mu.Unlock()
	creation, err := carriers.Begin()
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(carrierCtx, cancel)
	return ctx, creation, func() {
		stop()
		cancel()
	}, nil
}

type runtimeClientDialer struct {
	runtime *runtimeClientState
	base    N.Dialer
}

type runtimeCSTPConn struct{ net.Conn }

func (c *runtimeCSTPConn) Close() error {
	err := c.Conn.Close()
	if err == outbound.ErrRuntimeClosePending {
		// The carrier is already registered. The endpoint waits for its actual
		// close result before releasing the runtime owner.
		return nil
	}
	return err
}

type runtimeDTLSConn struct {
	runtimeCSTPConn
	net.PacketConn
}

func (c *runtimeDTLSConn) Close() error { return c.runtimeCSTPConn.Close() }

func (d *runtimeClientDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	r := d.runtime
	ctx, creation, cancel, err := r.beginCarrier(ctx)
	if err != nil {
		return nil, err
	}
	defer creation.Done()
	defer cancel()
	ctx, release, err := r.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, err = outbound.ContextForRuntimeOwnedSession(ctx, r.source)
	if err != nil {
		return nil, err
	}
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
	if packet, ok := wrapped.(net.PacketConn); ok {
		return &runtimeDTLSConn{runtimeCSTPConn{wrapped}, packet}, nil
	}
	return &runtimeCSTPConn{wrapped}, nil
}

func (d *runtimeClientDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	r := d.runtime
	ctx, creation, cancel, err := r.beginCarrier(ctx)
	if err != nil {
		return nil, err
	}
	defer creation.Done()
	defer cancel()
	ctx, release, err := r.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, err = outbound.ContextForRuntimeOwnedSession(ctx, r.source)
	if err != nil {
		return nil, err
	}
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

var _ endpoint.RuntimePreparedEndpoint = (*Endpoint)(nil)

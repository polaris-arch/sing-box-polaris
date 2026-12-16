package openconnect

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

// The published endpoint and its DNS transport belong to a graph resource.
// A closed OpenConnect client and its device cannot be started again.
// Compensation constructs a new physical endpoint under the original resource.
type runtimeClientHandoff struct {
	open   func(context.Context) (*Endpoint, error)
	active atomic.Pointer[Endpoint]
	mu     sync.Mutex
	scope  *adapter.Scope
	closed bool
}

func (e *Endpoint) activePhysical() *Endpoint {
	if e.handoff != nil {
		if active := e.handoff.active.Load(); active != nil {
			return active
		}
	}
	return e
}

func (e *Endpoint) RuntimeCanHandoffSystem() bool {
	return e.handoff != nil
}

// The forward dispatcher attaches its return path to the physical device
// behind this logical port. Retiring that attachment with the physical endpoint
// lets the next flow attach to the restored device.
func (e *Endpoint) RuntimePortRetiring() <-chan struct{} {
	e = e.activePhysical()
	if e.runtime == nil {
		return nil
	}
	return e.runtime.ctx.Done()
}

func (e *Endpoint) RuntimeWaitHandoff(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	active := e.activePhysical()
	if active.onDemand {
		// An on-demand client stays idle until resumed; the handoff must
		// still prove the tunnel before publication or restoration.
		active.client.Resume()
	}
	return active.waitConfigured(ctx)
}

// The plan admits only endpoints with a handoff owner.
func (e *Endpoint) RuntimeSuspendPhysical(ctx context.Context) error {
	e.handoff.mu.Lock()
	defer e.handoff.mu.Unlock()
	return e.joinPhysical(ctx)
}

func (e *Endpoint) joinPhysical(ctx context.Context) error {
	active := e.activePhysical().runtime
	go active.close()
	select {
	case <-active.closeDone:
		if active.closeErr != nil || e.handoff.scope == nil {
			return active.closeErr
		}
		return e.handoff.scope.Close()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Endpoint) RuntimeRestorePhysical(ctx context.Context) error {
	h := e.handoff
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	// A timed-out suspend may still own the native device and carriers.
	if err := e.joinPhysical(ctx); err != nil {
		return err
	}

	scope := adapter.NewScope(e.ctx, e.logger)
	active, err := h.open(adapter.ContextWithConstructionScope(scope.Context(), scope))
	if err != nil {
		return errors.Join(err, scope.Close())
	}
	active.logical = e
	h.scope = scope
	h.active.Store(active)
	if err = active.RuntimeStagePhysical(ctx); err != nil {
		return errors.Join(err, scope.Close())
	}
	// The restored client keeps reconnecting to a server that is down.
	waitErr := e.RuntimeWaitHandoff(ctx)
	publish, err := active.RuntimePreparePublication()
	if err != nil {
		return errors.Join(waitErr, err, scope.Close())
	}
	publish()
	e.notifyStatusUpdated()
	return waitErr
}

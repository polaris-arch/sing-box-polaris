package openvpn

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
// An OpenVPN client itself cannot be started again after its carrier is joined.
// Compensation constructs a new client under the original resource.
type runtimeClientHandoff struct {
	open   func(context.Context) (*ClientEndpoint, error)
	active atomic.Pointer[ClientEndpoint]
	mu     sync.Mutex
	scope  *adapter.Scope
	closed bool
}

func (c *ClientEndpoint) activePhysical() *ClientEndpoint {
	if c.handoff != nil {
		if active := c.handoff.active.Load(); active != nil {
			return active
		}
	}
	return c
}

func (c *ClientEndpoint) RuntimeCanHandoffSystem() bool {
	return c.handoff != nil
}

// The forward dispatcher attaches its return path to the physical device
// behind this logical port. Retiring that attachment with the physical client
// lets the next flow attach to the restored device.
func (c *ClientEndpoint) RuntimePortRetiring() <-chan struct{} {
	c = c.activePhysical()
	if c.runtime == nil {
		return nil
	}
	return c.runtime.ctx.Done()
}

func (c *ClientEndpoint) RuntimeWaitHandoff(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	active := c.activePhysical()
	if active.onDemand {
		// An on-demand client stays idle until resumed; the handoff must
		// still prove authentication before publication or restoration.
		active.client.Resume()
	}
	return active.waitAuthenticated(ctx)
}

// The plan admits only endpoints with a handoff owner.
func (c *ClientEndpoint) RuntimeSuspendPhysical(ctx context.Context) error {
	c.handoff.mu.Lock()
	defer c.handoff.mu.Unlock()
	return c.joinPhysical(ctx)
}

func (c *ClientEndpoint) joinPhysical(ctx context.Context) error {
	active := c.activePhysical().runtime
	go active.close()
	select {
	case <-active.closeDone:
		if active.closeErr != nil || c.handoff.scope == nil {
			return active.closeErr
		}
		return c.handoff.scope.Close()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *ClientEndpoint) RuntimeRestorePhysical(ctx context.Context) error {
	h := c.handoff
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	// A timed-out suspend may still own the native device and carrier.
	if err := c.joinPhysical(ctx); err != nil {
		return err
	}

	scope := adapter.NewScope(c.ctx, c.logger)
	active, err := h.open(adapter.ContextWithConstructionScope(scope.Context(), scope))
	if err != nil {
		return errors.Join(err, scope.Close())
	}
	active.logical = c
	h.scope = scope
	h.active.Store(active)
	if err = active.RuntimeStagePhysical(ctx); err == nil {
		err = c.RuntimeWaitHandoff(ctx)
	}
	if err != nil {
		return errors.Join(err, scope.Close())
	}
	publish, err := active.RuntimePreparePublication()
	if err != nil {
		return errors.Join(err, scope.Close())
	}
	publish()
	c.notifyStatusUpdated()
	return nil
}

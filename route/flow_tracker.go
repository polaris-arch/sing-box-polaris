package route

import (
	"context"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
)

var (
	_ tun.FlowTracker = (*flowInterrupter)(nil)
	_ tun.FlowTracker = (*multiFlowTracker)(nil)
)

type multiFlowTracker struct {
	access   sync.Mutex
	trackers []tun.FlowTracker
}

func (t *multiFlowTracker) AttachFlow(handle tun.FlowHandle) {
	var arm func()
	t.access.Lock()
	for _, tracker := range t.trackers {
		if interrupter, ok := tracker.(*flowInterrupter); ok {
			arm = interrupter.attachFlow(handle)
		} else {
			tracker.AttachFlow(handle)
		}
	}
	t.access.Unlock()
	if arm != nil {
		arm()
	}
}

func (t *multiFlowTracker) CountForward(n int) {
	for _, tracker := range t.trackers {
		tracker.CountForward(n)
	}
}

func (t *multiFlowTracker) CountReverse(n int) {
	for _, tracker := range t.trackers {
		tracker.CountReverse(n)
	}
}

func (t *multiFlowTracker) FlowEstablished() {
	for _, tracker := range t.trackers {
		tracker.FlowEstablished()
	}
}

func (t *multiFlowTracker) CloseFlow(reason tun.FlowCloseReason) {
	t.access.Lock()
	defer t.access.Unlock()
	for _, tracker := range t.trackers {
		tracker.CloseFlow(reason)
	}
}

type runtimePortFlowTracker struct {
	tun.FlowTracker
	ctx      context.Context
	outbound adapter.Outbound
}

func (t *runtimePortFlowTracker) AttachFlow(handle tun.FlowHandle) {
	t.FlowTracker.AttachFlow(handle)
	// The same tracker can attach to a fallback socket before it is routed.
	if port, ok := t.outbound.(tun.Port); ok && tun.FlowHasRetainedPort(handle, port) {
		anchorRuntimeFlow(t.ctx, t.outbound)
	}
}

type flowInterrupter struct {
	chain   []adapter.Outbound
	network string
	detach  func()
}

func newFlowInterrupter(chain []adapter.Outbound, network string) *flowInterrupter {
	if len(chain) < 2 {
		return nil
	}
	return &flowInterrupter{chain: chain, network: network}
}

type flowCloser struct {
	tun.FlowHandle
}

func (c flowCloser) Close() error {
	c.CloseFlow()
	return nil
}

func (t *flowInterrupter) AttachFlow(handle tun.FlowHandle) {
	if arm := t.attachFlow(handle); arm != nil {
		arm()
	}
}

func (t *flowInterrupter) attachFlow(handle tun.FlowHandle) func() {
	if t.chain == nil {
		return nil
	}
	closer := flowCloser{handle}
	guard := &routeInterruptCloser{closer: closer}
	detach, current := attachRouteGroups(t.chain, t.network, guard)
	t.detach, t.chain = detach, nil
	// CloseFlow can call back into the tracker synchronously.
	return func() {
		if !current || !guard.state.CompareAndSwap(routeInterruptPending, routeInterruptArmed) {
			_ = closer.Close()
		}
	}
}

func (t *flowInterrupter) CountForward(n int) {
}

func (t *flowInterrupter) CountReverse(n int) {
}

func (t *flowInterrupter) FlowEstablished() {
}

func (t *flowInterrupter) CloseFlow(reason tun.FlowCloseReason) {
	if t.detach != nil {
		t.detach()
	}
	t.detach, t.chain = nil, nil
}

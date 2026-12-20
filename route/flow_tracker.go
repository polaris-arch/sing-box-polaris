package route

import (
	"context"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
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
	t.access.Lock()
	defer t.access.Unlock()
	for _, tracker := range t.trackers {
		tracker.AttachFlow(handle)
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
	groups   []adapter.OutboundGroup
	network  string
	removers []func()
	closed   bool
}

func newFlowInterrupter(chain []adapter.Outbound, network string) *flowInterrupter {
	groups := common.FilterIsInstance(chain, func(it adapter.Outbound) (adapter.OutboundGroup, bool) {
		group, isGroup := it.(adapter.OutboundGroup)
		return group, isGroup
	})
	if len(groups) == 0 {
		return nil
	}
	return &flowInterrupter{groups: groups, network: network}
}

type flowCloser struct {
	tun.FlowHandle
}

func (c flowCloser) Close() error {
	c.CloseFlow()
	return nil
}

func (t *flowInterrupter) AttachFlow(handle tun.FlowHandle) {
	if t.closed {
		return
	}
	closer := flowCloser{handle}
	for _, group := range t.groups {
		t.removers = append(t.removers, adapter.AttachOutboundGroupConnection(group, t.network, closer))
	}
}

func (t *flowInterrupter) CountForward(n int) {
}

func (t *flowInterrupter) CountReverse(n int) {
}

func (t *flowInterrupter) FlowEstablished() {
}

func (t *flowInterrupter) CloseFlow(reason tun.FlowCloseReason) {
	t.closed = true
	for _, remove := range t.removers {
		remove()
	}
}

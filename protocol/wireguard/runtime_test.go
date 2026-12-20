package wireguard

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
)

func TestRuntimePortRetiresWithPhysicalChild(t *testing.T) {
	physical := func() *runtimeEndpointPhysical {
		ctx, cancel := context.WithCancel(context.Background())
		return &runtimeEndpointPhysical{ctx: ctx, cancel: cancel, scope: adapter.NewScope(ctx, nil), callbacks: outbound.NewRuntimeIOFence(nil), carriers: outbound.NewRuntimeIOFenceSet(), done: make(chan struct{})}
	}
	first, second := physical(), physical()
	defer second.close()
	logical := &Endpoint{runtime: &runtimeEndpointState{physical: first}}
	port, ok := any(logical).(interface{ RuntimePortRetiring() <-chan struct{} })
	if !ok {
		t.Fatal("logical port does not retire with its physical child")
	}
	retiring := port.RuntimePortRetiring()
	_ = first.close()
	select {
	case <-retiring:
	default:
		t.Fatal("closed physical child kept its return path")
	}
	if err := logical.DetachReturn(nil); err != nil {
		t.Fatal("retired return path cannot detach from the closed child:", err)
	}
	logical.runtime.physical = second
	select {
	case <-port.RuntimePortRetiring():
		t.Fatal("restored physical child inherited the retired return path")
	default:
	}
}

package wireguard

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	N "github.com/sagernet/sing/common/network"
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
	if _, _, _, released := logical.RuntimePhysicalIdentity(); released {
		t.Fatal("active physical child appeared to release ownership")
	}
	_ = first.close()
	select {
	case <-retiring:
	default:
		t.Fatal("closed physical child kept its return path")
	}
	if err := logical.DetachReturn(nil); err != nil {
		t.Fatal("retired return path cannot detach from the closed child:", err)
	}
	if _, _, _, released := logical.RuntimePhysicalIdentity(); !released {
		t.Fatal("logical retirement still holds the closed device")
	}
	logical.runtime.physical = second
	select {
	case <-port.RuntimePortRetiring():
		t.Fatal("restored physical child inherited the retired return path")
	default:
	}
	if _, _, _, released := logical.RuntimePhysicalIdentity(); released {
		t.Fatal("restored physical child has no live ownership")
	}
}

func TestRuntimeRestorePreservesEachAssignedSystemDeviceName(t *testing.T) {
	ctx := t.Context()
	logger := log.NewNOPFactory().Logger()
	newChild := func(ctx context.Context, name string) (*Endpoint, error) {
		transport, err := wireguard.NewEndpoint(wireguard.EndpointOptions{
			Context: ctx, Logger: logger, System: true, Name: name,
			PrivateKey:   "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			CreateDialer: func(string) N.Dialer { return nil },
		})
		if err != nil {
			return nil, err
		}
		// Only reserve a name for the in-memory child. Nothing calls Start.
		if err := transport.Initialize(nil); err != nil {
			return nil, err
		}
		return &Endpoint{endpoint: transport}, nil
	}

	type previousOwner struct {
		endpoint *Endpoint
		name     string
	}
	var previous []previousOwner
	for _, name := range []string{"wg-restore0", "wg-restore1"} {
		child, err := newChild(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		physicalContext, cancel := context.WithCancel(ctx)
		physical := &runtimeEndpointPhysical{ctx: physicalContext, cancel: cancel, child: child, scope: adapter.NewScope(physicalContext, logger), callbacks: outbound.NewRuntimeIOFence(nil), carriers: outbound.NewRuntimeIOFenceSet(), done: make(chan struct{})}
		physical.scope.Add(child.endpoint.Close)
		operation := &runtimeEndpointOperation{done: make(chan struct{})}
		close(operation.done)
		// Both logical configurations originally requested automatic naming.
		logical := &Endpoint{ctx: ctx, logger: logger, runtime: &runtimeEndpointState{options: option.WireGuardEndpointOptions{System: true}, physical: physical, operation: operation, closeDone: make(chan struct{})}}
		t.Cleanup(func() {
			if err := logical.RuntimeCloseAndWait(); err != nil {
				t.Error(err)
			}
		})
		logical.runtime.openPhysical = func(replacement *runtimeEndpointPhysical) error {
			name := logical.RuntimeSystemDeviceName()
			if name == "" {
				// Model fresh allocation after both old devices released their names.
				name = "wg-restore0"
			}
			child, err := newChild(replacement.ctx, name)
			if err == nil {
				replacement.child = child
				replacement.scope.Add(child.endpoint.Close)
			}
			return err
		}
		if got := logical.RuntimeSystemDeviceName(); got != name {
			t.Fatalf("initial owner reports %q, want %q", got, name)
		}
		previous = append(previous, previousOwner{logical, name})
	}
	for _, owner := range previous {
		if err := owner.endpoint.RuntimeSuspendPhysical(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for i := len(previous) - 1; i >= 0; i-- {
		owner := previous[i]
		if err := owner.endpoint.RuntimeRestorePhysical(ctx); err != nil {
			t.Fatal(err)
		}
		if got := owner.endpoint.RuntimeSystemDeviceName(); got != owner.name {
			t.Fatalf("restored owner has system interface %q, want %q", got, owner.name)
		}
	}
}

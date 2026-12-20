package adapter

import (
	"context"
	"errors"

	"github.com/sagernet/sing-tun"
)

// RuntimeFlowOwnership transfers one admitted graph continuation to the TUN
// dispatcher. Context binding is borrowed; escaping users must Retain first.
func RuntimeFlowOwnership(lease RuntimeLease) tun.FlowOwnership {
	if lease == nil {
		return nil
	}
	return &runtimeFlowOwnership{lease: lease}
}

type runtimeFlowOwnership struct{ lease RuntimeLease }

// IsRuntimeFlowLease verifies an original TUN verdict delivery. Substituting
// another graph handle makes the context a regular continuation again.
func IsRuntimeFlowLease(ctx context.Context) bool {
	value, _ := ctx.Value(runtimeLeaseContextKey{}).(runtimeLeaseContextValue)
	return value.fromFlow
}

func (o *runtimeFlowOwnership) Retain() (tun.FlowOwnership, error) {
	lease, err := o.lease.Fork()
	if err != nil {
		return nil, err
	}
	return RuntimeFlowOwnership(lease), nil
}

func (o *runtimeFlowOwnership) BindContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, runtimeLeaseContextKey{}, runtimeLeaseContextValue{lease: o.lease, fromFlow: true})
}

func (o *runtimeFlowOwnership) RetainPort(port tun.Port) (tun.PortOwnership, error) {
	view, ok := o.lease.View().(RuntimePortView)
	if !ok {
		return nil, errors.New("runtime view has no port resource inventory")
	}
	id, ok := view.RuntimePortResource(port)
	if !ok {
		return nil, errors.New("port is outside admitted runtime closure")
	}
	lease, err := o.lease.RetainResource(id)
	if err != nil {
		return nil, err
	}
	var physicalRetiring <-chan struct{}
	if physical, ok := port.(interface{ RuntimePortRetiring() <-chan struct{} }); ok {
		physicalRetiring = physical.RuntimePortRetiring()
		select {
		case <-physicalRetiring:
			lease.Release()
			return nil, errors.New("physical port retired")
		default:
		}
	}
	return &runtimePortOwnership{lease: lease, physicalRetiring: physicalRetiring}, nil
}

func (o *runtimeFlowOwnership) Release() { o.lease.Release() }

type runtimePortOwnership struct {
	lease            RuntimeResourceLease
	physicalRetiring <-chan struct{}
}

func (o *runtimePortOwnership) Retain() (tun.PortOwnership, error) {
	select {
	case <-o.physicalRetiring:
		return nil, errors.New("physical port retired")
	default:
	}
	lease, err := o.lease.Fork()
	if err != nil {
		return nil, err
	}
	return &runtimePortOwnership{lease: lease, physicalRetiring: o.physicalRetiring}, nil
}
func (o *runtimePortOwnership) PhysicalRetiring() <-chan struct{} { return o.physicalRetiring }
func (o *runtimePortOwnership) Retiring() <-chan struct{}         { return o.lease.Retiring() }
func (o *runtimePortOwnership) Release()                          { o.lease.Release() }

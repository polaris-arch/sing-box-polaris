package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	protocolOC "github.com/sagernet/sing-box/protocol/openconnect"
)

// Prepared clients own their engines and may allocate a system device during
// cold startup. Publication callbacks contain only prevalidated RAM stores.
type runtimePreparedClientEndpoint interface {
	adapter.Endpoint
	RuntimeValidate() error
	RuntimeReservePhysical(context.Context) error
	RuntimeStagePhysical(context.Context) error
	RuntimeReleasePhysicalReservation(context.Context) error
	RuntimeCloseAndWait() error
	RuntimePreparePublication() (func(), error)
}

type runtimeClientEndpointTransaction struct {
	next     []runtimePreparedClientEndpoint
	reserved []runtimePreparedClientEndpoint
	publish  []func()
	handoffs map[string]runtimeOpenConnectHandoff
	paused   []runtimePausedOpenConnect
}

type runtimePausedOpenConnect struct {
	next     *protocolOC.Endpoint
	previous *protocolOC.Endpoint
	restore  func(context.Context) error
}

func runtimeClientEndpointParticipants(resources []*runtimeResource) []runtimePreparedClientEndpoint {
	var result []runtimePreparedClientEndpoint
	seen := make(map[adapter.Endpoint]bool)
	for _, resource := range resources {
		for _, component := range resource.components {
			if value, ok := component.endpoint.(runtimePreparedClientEndpoint); ok && !seen[value] {
				seen[value] = true
				result = append(result, value)
			}
		}
	}
	return result
}

func runtimeClientSystemDevices(endpoints []option.Endpoint) map[string]bool {
	var devices map[string]bool
	for i, endpoint := range endpoints {
		var system bool
		switch options := endpoint.Options.(type) {
		case *option.OpenConnectEndpointOptions:
			system = options.System
		case *option.OpenVPNClientEndpointOptions:
			system = options.System
		}
		if system {
			if devices == nil {
				devices = make(map[string]bool)
			}
			tag := endpoint.Tag
			if tag == "" {
				tag = fmt.Sprint(i)
			}
			devices[tag] = true
		}
	}
	return devices
}

func (t *runtimeClientEndpointTransaction) stage(ctx context.Context) error {
	// Validate every participant before any candidate is allowed to bind.
	for _, value := range t.next {
		if err := value.RuntimeValidate(); err != nil {
			return err
		}
	}
	for _, value := range t.next {
		if err := ctx.Err(); err != nil {
			return err
		}
		t.reserved = append(t.reserved, value)
		if err := value.RuntimeReservePhysical(ctx); err != nil {
			return err
		}
	}
	for _, value := range t.next {
		if err := ctx.Err(); err != nil {
			return err
		}
		var previous *protocolOC.Endpoint
		if next, ok := value.(*protocolOC.Endpoint); ok {
			previous = t.handoffs[next.Tag()].previous
			if previous != nil {
				t.paused = append(t.paused, runtimePausedOpenConnect{next: next, previous: previous})
				restore, err := previous.RuntimeSuspendForDTLSHandoff()
				t.paused[len(t.paused)-1].restore = restore
				if err != nil {
					return err
				}
			}
		}
		if err := value.RuntimeStagePhysical(ctx); err != nil {
			return err
		}
		if previous != nil {
			if err := t.paused[len(t.paused)-1].next.RuntimeWaitDTLS(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *runtimeClientEndpointTransaction) preparePublication() error {
	t.publish = nil
	for _, value := range t.next {
		publish, err := value.RuntimePreparePublication()
		if err != nil {
			return err
		}
		if publish == nil {
			return errors.New("endpoint returned no prepared publication")
		}
		t.publish = append(t.publish, publish)
	}
	for _, handoff := range t.paused {
		t.publish = append(t.publish, handoff.previous.RuntimeMarkDTLSHandedOff)
	}
	return nil
}

func (t *runtimeClientEndpointTransaction) compensate(ctx context.Context) error {
	var result error
	closeFailed := make(map[runtimePreparedClientEndpoint]bool)
	for _, value := range slices.Backward(t.next) {
		if err := value.RuntimeCloseAndWait(); err != nil {
			closeFailed[value] = true
			result = errors.Join(result, err)
		}
	}
	for _, value := range slices.Backward(t.reserved) {
		result = errors.Join(result, value.RuntimeReleasePhysicalReservation(ctx))
	}
	for _, handoff := range slices.Backward(t.paused) {
		if handoff.restore == nil || closeFailed[handoff.next] {
			result = errors.Join(result, errors.New("OpenConnect fixed DTLS handoff could not be rolled back"))
			continue
		}
		result = errors.Join(result, handoff.restore(ctx))
	}
	return result
}

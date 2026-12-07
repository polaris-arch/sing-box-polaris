package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	protocolOC "github.com/sagernet/sing-box/protocol/openconnect"
	protocolOVPN "github.com/sagernet/sing-box/protocol/openvpn"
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
	next       []runtimePreparedClientEndpoint
	reserved   []runtimePreparedClientEndpoint
	publish    []func()
	handoffs   map[string]runtimeOpenConnectHandoff
	paused     []runtimePausedOpenConnect
	openvpn    runtimeOpenVPNSystemHandoffs
	stopped    []*protocolOVPN.ClientEndpoint
	restoreErr error
}

type runtimePausedOpenConnect struct {
	next    *protocolOC.Endpoint
	publish func()
	restore func(context.Context) error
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
	for _, previous := range t.openvpn.previous {
		if err := ctx.Err(); err != nil {
			return err
		}
		t.stopped = append(t.stopped, previous)
		if err := previous.RuntimeSuspendPhysical(ctx); err != nil {
			return err
		}
	}
	for _, value := range t.next {
		if err := ctx.Err(); err != nil {
			return err
		}
		var wait func(context.Context) error
		if next, ok := value.(*protocolOVPN.ClientEndpoint); ok && t.openvpn.wait[next.Tag()] {
			wait = next.RuntimeWaitHandoff
		}
		if next, ok := value.(*protocolOC.Endpoint); ok {
			handoff := t.handoffs[next.Tag()]
			if previous := handoff.previous; previous != nil {
				paused := runtimePausedOpenConnect{next: next}
				var err error
				if handoff.hotp {
					paused.publish, paused.restore, err = previous.RuntimePauseHOTPHandoff(next)
					wait = next.RuntimeWaitHOTP
				} else {
					paused.publish = previous.RuntimeMarkDTLSHandedOff
					paused.restore, err = previous.RuntimeSuspendForDTLSHandoff()
					wait = next.RuntimeWaitDTLS
				}
				if !handoff.hotp || paused.restore != nil {
					t.paused = append(t.paused, paused)
				}
				if err != nil {
					return err
				}
			}
		}
		if err := value.RuntimeStagePhysical(ctx); err != nil {
			return err
		}
		if wait != nil {
			if err := wait(ctx); err != nil {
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
		t.publish = append(t.publish, handoff.publish)
	}
	return nil
}

func (t *runtimeClientEndpointTransaction) compensate(ctx context.Context) error {
	var result error
	var openVPNCloseErr error
	closeFailed := make(map[runtimePreparedClientEndpoint]bool)
	for _, value := range slices.Backward(t.next) {
		if err := value.RuntimeCloseAndWait(); err != nil {
			closeFailed[value] = true
			result = errors.Join(result, err)
			if _, ok := value.(*protocolOVPN.ClientEndpoint); ok {
				openVPNCloseErr = errors.Join(openVPNCloseErr, err)
			}
		}
	}
	for _, value := range slices.Backward(t.reserved) {
		result = errors.Join(result, value.RuntimeReleasePhysicalReservation(ctx))
	}
	for _, handoff := range slices.Backward(t.paused) {
		if handoff.restore == nil || closeFailed[handoff.next] {
			result = errors.Join(result, errors.New("OpenConnect credential or port handoff could not be rolled back"))
			continue
		}
		result = errors.Join(result, handoff.restore(ctx))
	}
	for _, previous := range slices.Backward(t.stopped) {
		if openVPNCloseErr != nil {
			t.restoreErr = fmt.Errorf("OpenVPN candidate cleanup did not complete: %w", openVPNCloseErr)
			break
		}
		t.restoreErr = errors.Join(t.restoreErr, previous.RuntimeRestorePhysical(ctx))
	}
	return errors.Join(result, t.restoreErr)
}

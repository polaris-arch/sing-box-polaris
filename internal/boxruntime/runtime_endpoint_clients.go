package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/sagernet/sing-box/adapter"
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
	next       []runtimePreparedClientEndpoint
	reserved   []runtimePreparedClientEndpoint
	publish    []func()
	handoffs   map[string]runtimeOpenConnectHandoff
	paused     []runtimePausedOpenConnect
	system     runtimeSystemHandoffs
	stopped    []runtimeSystemHandoffEndpoint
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
	for _, previous := range t.system.previous {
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
		if next, ok := value.(runtimeSystemHandoffEndpoint); ok && t.system.wait[next.Tag()] {
			wait = next.RuntimeWaitHandoff
		}
		if next, ok := value.(*protocolOC.Endpoint); ok {
			handoff := t.handoffs[next.Tag()]
			if previous := handoff.previous; previous != nil && handoff.serial {
				// A system device handoff has already stopped this client.
				if !slices.Contains(t.system.previous, runtimeSystemHandoffEndpoint(previous)) {
					t.stopped = append(t.stopped, previous)
					if err := previous.RuntimeSuspendPhysical(ctx); err != nil {
						return err
					}
				}
				wait = next.RuntimeWaitHandoff
			} else if previous != nil {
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
	for _, handoff := range t.handoffs {
		if handoff.serial {
			t.publish = append(t.publish, handoff.previous.RuntimeMarkDTLSHandedOff)
		}
	}
	return nil
}

func (t *runtimeClientEndpointTransaction) compensate(ctx context.Context) error {
	var result error
	var systemCloseErr error
	closeFailed := make(map[runtimePreparedClientEndpoint]bool)
	for _, value := range slices.Backward(t.next) {
		if err := value.RuntimeCloseAndWait(); err != nil {
			closeFailed[value] = true
			result = errors.Join(result, err)
			if _, ok := value.(runtimeSystemHandoffEndpoint); ok {
				systemCloseErr = errors.Join(systemCloseErr, err)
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
		if systemCloseErr != nil {
			t.restoreErr = fmt.Errorf("system device candidate cleanup did not complete: %w", systemCloseErr)
			break
		}
		t.restoreErr = errors.Join(t.restoreErr, previous.RuntimeRestorePhysical(ctx))
	}
	return errors.Join(result, t.restoreErr)
}

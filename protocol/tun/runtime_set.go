package tun

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync/atomic"

	C "github.com/sagernet/sing-box/constant"
)

// RuntimeSetTransaction replaces only physical TUN participants. Existing
// non-TUN resources and the current Box graph remain alive throughout staging.
// Physical replacement resets affected TUN sessions and cannot undo that reset.
// Route-only changes on an externally resolved Linux TUN and Windows exclusion
// changes hand the live device over and keep its local sessions.
type RuntimeSetTransaction struct {
	previous          []*Inbound
	next              []*Inbound
	attempted         []*Inbound
	routesOnly        bool
	queueOwner        *runtimeTunPhysical
	sessionsReset     *atomic.Bool
	staged            bool
	stageComplete     bool
	compensated       bool
	compensationError error
	reclassifyErr     error
}

func NewRuntimeSetTransaction(previous, next []*Inbound) *RuntimeSetTransaction {
	return &RuntimeSetTransaction{sessionsReset: new(atomic.Bool), previous: append([]*Inbound(nil), previous...), next: append([]*Inbound(nil), next...)}
}

// KeepsWindowsDevice checks the actual owners before admitting an update
// without consent to reset existing flows. Native provider FDs never qualify.
func (t *RuntimeSetTransaction) KeepsWindowsDevice() bool {
	if !C.IsWindows || len(t.previous) != 1 || len(t.next) != 1 || t.previous[0].usePlatformInterface || t.next[0].usePlatformInterface {
		return false
	}
	old, next := t.previous[0].runtime.options, t.next[0].runtime.options
	if !old.AutoRoute || len(old.RouteAddressSet) != 0 || len(old.RouteExcludeAddressSet) != 0 || slices.Equal(old.RouteExcludeAddress, next.RouteExcludeAddress) {
		return false
	}
	old.RouteExcludeAddress = next.RouteExcludeAddress
	return reflect.DeepEqual(old, next)
}

func (t *RuntimeSetTransaction) Stage(ctx context.Context) error {
	if t.staged {
		return errors.New("TUN physical transaction already staged")
	}
	// Validate the entire finite inventory before touching any old device.
	seen := make(map[*Inbound]bool)
	for _, participant := range append(append([]*Inbound(nil), t.previous...), t.next...) {
		if participant == nil || seen[participant] {
			return errors.New("TUN transaction requires distinct physical owners")
		}
		seen[participant] = true
		if err := participant.RuntimeValidate(); err != nil {
			return err
		}
		if len(t.previous) != 0 {
			if err := participant.RuntimeReplacementSupported(); err != nil {
				return err
			}
		}
	}
	externalDNS := len(t.previous) == 1 && len(t.next) == 1 && (t.previous[0].runtime.options.LinuxResolvedExternal || t.next[0].runtime.options.LinuxResolvedExternal)
	if externalDNS || t.KeepsWindowsDevice() {
		if externalDNS && !runtimeRoutesOnly(t.previous[0].runtime.options, t.next[0].runtime.options) {
			return errors.New("TUN with external resolved DNS can change only routing in place")
		}
		t.staged, t.routesOnly = true, true
		// Arm the live device's readers before closing flow admission or
		// resetting conntrack marks that can send a first packet back here.
		if p := t.previous[0].activeRuntimePhysical(); p != nil {
			wait := make(chan struct{})
			p.queueReady.Store(&wait)
			t.queueOwner = p
		}
		if err := t.next[0].runtimeTakeRoutes(ctx, t.previous[0], t); err != nil {
			return err
		}
		t.stageComplete = true
		return nil
	}
	// Bind native original owners before touching any old physical resource.
	for _, next := range t.next {
		if next.platformInterface == nil || !next.platformInterface.UsePlatformInterface() {
			continue
		}
		if len(t.previous) == 0 {
			continue
		} // V1 initial startup
		if len(t.previous) != 1 || len(t.next) != 1 {
			return errors.New("native TUN transaction requires one exact carrier")
		}
		if err := next.bindRuntimeNativePrevious(t.previous[0]); err != nil {
			return err
		}
	}
	t.staged = true
	for _, previous := range t.previous {
		if err := ctx.Err(); err != nil {
			return err
		}
		t.attempted = append(t.attempted, previous)
		t.sessionsReset.Store(true)
		if err := previous.RuntimeSuspendPhysical(ctx); err != nil {
			return err
		}
	}
	for _, next := range t.next {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := next.RuntimeStagePhysical(ctx); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	t.stageComplete = true
	return nil
}

func (t *RuntimeSetTransaction) PreparePublication() (*RuntimeTunPublication, error) {
	if !t.stageComplete || t.compensated {
		return nil, errors.New("TUN transaction is not publishable")
	}
	return PrepareRuntimeTunPublication(t.next)
}

func (t *RuntimeSetTransaction) Compensate(ctx context.Context) error {
	if !t.staged {
		return nil // validation failed before any physical effect
	}
	if t.compensated {
		return t.compensationError
	}
	t.compensated = true
	if t.routesOnly {
		if t.queueOwner != nil {
			// A failed rollback must not strand the reader. The admission
			// gate stays closed unless publication actually succeeds.
			defer t.queueOwner.resumeQueue()
		}
		previous := t.previous[0]
		t.compensationError = previous.runtimeTakeRoutes(ctx, t.next[0], t)
		if t.compensationError != nil {
			return t.compensationError
		}
		publication, err := PrepareRuntimeTunPublication([]*Inbound{previous})
		if err != nil {
			t.compensationError = err
			return err
		}
		publication.Publish()
		// The old routing policy can admit traffic even if retiring flows
		// reclassified by the rollback remains unconfirmed.
		t.compensationError = t.reclassifyErr
		return t.compensationError
	}
	// Do not reopen old devices while a new/uncertain owner may still own the
	// interface, routes or platform VPN handle.
	for _, next := range slices.Backward(t.next) {
		if err := next.RuntimeSuspendPhysical(ctx); err != nil {
			t.compensationError = errors.Join(t.compensationError, err)
		}
	}
	if t.compensationError != nil {
		return t.compensationError
	}
	// Native Abort may replay old settings and produce a different original FD.
	// It runs only after every candidate reader/duplicate has truly joined.
	for _, next := range slices.Backward(t.next) {
		if err := next.RuntimeAbortNative(ctx); err != nil {
			t.compensationError = errors.Join(t.compensationError, err)
		}
	}
	if t.compensationError != nil {
		return t.compensationError
	}
	for _, previous := range t.attempted {
		if err := previous.RuntimeStagePhysical(ctx); err != nil {
			t.compensationError = errors.Join(t.compensationError, err)
			continue
		}
		publication, err := PrepareRuntimeTunPublication([]*Inbound{previous})
		if err != nil {
			t.compensationError = errors.Join(t.compensationError, err)
			continue
		}
		publication.Publish()
	}
	return t.compensationError
}

func (t *RuntimeSetTransaction) AffectedSessionsReset() bool {
	return t.sessionsReset.Load()
}

// ReclassificationError reports flow-cleanup uncertainty after a successful
// Stage. The installed policy and the result of staging are independent.
func (t *RuntimeSetTransaction) ReclassificationError() error {
	return t.reclassifyErr
}

// SessionResetStatus keeps only the reset flag alive. The physical handover
// can outlive cancellation of both staging and compensation.
func (t *RuntimeSetTransaction) SessionResetStatus() func() bool {
	return t.sessionsReset.Load
}

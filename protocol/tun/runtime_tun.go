package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
)

type (
	runtimePhysicalTunKey struct{}
	runtimeTunPhysical    struct {
		inbound          *Inbound
		scope            *adapter.Scope
		callbacks        *outbound.RuntimeIOFence
		cancel           context.CancelFunc
		release          func() bool
		gate             atomic.Bool
		firstPublication chan struct{}
		queueReady       atomic.Pointer[chan struct{}]
		once             sync.Once
		done             chan struct{}
		err              error
		nativeOwner      *Inbound
		hostPort         *runtimeTunHostPort
	}
)

// admit joins active physical operations before the device scope can close.
func (p *runtimeTunPhysical) admit() (func(), error) {
	if !p.gate.Load() {
		return nil, net.ErrClosed
	}
	leave, err := p.callbacks.Acquire()
	if err != nil {
		return nil, err
	}
	if !p.gate.Load() {
		leave()
		return nil, net.ErrClosed
	}
	return leave, nil
}

type runtimeTunHostPort struct {
	tun.Port
	physical *runtimeTunPhysical
}

func (*runtimeTunHostPort) RoutedPort() {}

func (p *runtimeTunHostPort) RuntimePortRetiring() <-chan struct{} {
	return p.physical.scope.Context().Done()
}

func (p *runtimeTunHostPort) AttachReturn(returnPath tun.Return) error {
	leave, err := p.physical.admit()
	if err != nil {
		return err
	}
	defer leave()
	return p.Port.AttachReturn(returnPath)
}

func (p *runtimeTunHostPort) WritePackets(packets [][]byte) error {
	leave, err := p.physical.admit()
	if err != nil {
		return err
	}
	defer leave()
	return p.Port.WritePackets(packets)
}

func (p *runtimeTunHostPort) ReserveSelector(protocol uint8, address netip.AddrPort) bool {
	leave, err := p.physical.admit()
	if err != nil {
		return false
	}
	defer leave()
	reservation, ok := p.Port.(tun.PortWithSelectorReservation)
	return !ok || reservation.ReserveSelector(protocol, address)
}

// DetachReturn and ReleaseSelector must still reach the original stack after
// retirement. They only remove state from its dispatcher and directory.
func (p *runtimeTunHostPort) ReleaseSelector(protocol uint8, address netip.AddrPort) {
	if reservation, ok := p.Port.(tun.PortWithSelectorReservation); ok {
		reservation.ReleaseSelector(protocol, address)
	}
}

func (t *Inbound) activeRuntimePhysical() *runtimeTunPhysical {
	t.runtime.mu.Lock()
	p := t.runtime.physical
	closing := t.runtime.closing
	t.runtime.mu.Unlock()
	if closing || p == nil || !p.gate.Load() {
		return nil
	}
	return p
}

// RuntimeHostPort is resolved only from a leased active graph. The returned
// port remains tied to this physical stack even if the graph later replaces it.
func (t *Inbound) RuntimeHostPort() tun.RoutedPort {
	if t.runtime != nil {
		if p := t.activeRuntimePhysical(); p != nil && p.hostPort != nil {
			return p.hostPort
		}
	}
	return nil
}

func (p *runtimeTunPhysical) close() error {
	p.once.Do(func() {
		p.gate.Store(false)
		p.cancel()
		p.err = tls.NewRuntimeCleanupError(errors.New("TUN physical cleanup did not complete"))
		defer close(p.done)
		p.err = errors.Join(p.callbacks.RuntimeCloseAndWait(), p.scope.Close())
	})
	<-p.done
	return p.err
}

type (
	runtimeTunOperation struct {
		done chan struct{}
		err  error
	}
	runtimeTunState struct {
		mu              sync.Mutex
		owner           *Inbound
		options         option.TunInboundOptions
		openPhysical    func(*runtimeTunPhysical) error
		physical        *runtimeTunPhysical
		operation       *runtimeTunOperation
		closing         bool
		closed          chan struct{}
		closeOnce       sync.Once
		closeErr        error
		native          adapter.RuntimeTunSession
		nativePrevious  adapter.RuntimeTunSession
		nativeReceipt   *adapter.RuntimeTunReceipt
		nativeFinalized bool
		nativeError     error
	}
)

func (t *Inbound) initializeRuntimeTun(options option.TunInboundOptions) error {
	state := &runtimeTunState{owner: t, options: options, closed: make(chan struct{})}
	t.runtime = state
	state.openPhysical = t.openRuntimePhysical
	if err := adapter.DeferConstructionCleanup(t.ctx, t.RuntimeCloseAndWait); err != nil {
		return err
	}
	return adapter.ConstructionScopeErr(t.ctx)
}

func (t *Inbound) RuntimeValidate() error {
	if t.runtime == nil {
		return errors.New("TUN lacks private physical lifecycle")
	}
	return nil
}

// UpdateAndroidTunRoutes borrows the published platform session. Stop and
// physical replacement cannot release its descriptor during the handover.
func (t *Inbound) UpdateAndroidTunRoutes(ownerID string, open func(bool) (int, error), attached func(int) error) (bool, error) {
	r := t.runtime
	if r == nil {
		return false, errors.New("missing runtime TUN")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.physical
	if r.closing || r.nativeFinalized || p == nil || !p.gate.Load() || p.inbound == nil ||
		r.nativeReceipt == nil || !r.nativeReceipt.Published() || r.nativeReceipt.OwnerID() != ownerID {
		return false, errors.New("Android TUN owner changed")
	}
	stack, ok := p.inbound.tunStack.(interface {
		HandoverAndroidTun(func(bool) (int, error), func(int) error) (bool, error)
	})
	if !ok {
		return false, errors.New("active stack does not support Android TUN route handover")
	}
	return stack.HandoverAndroidTun(open, attached)
}

func (t *Inbound) PrepareRuntime(adapter.StartStage, *adapter.Scope) error {
	return t.RuntimeValidate()
}
func (t *Inbound) RuntimeListeners() []*listener.Listener { return nil }
func (t *Inbound) RuntimeStop() {
	if t.runtime == nil {
		return
	}
	t.runtime.mu.Lock()
	p, receipt := t.runtime.physical, t.runtime.nativeReceipt
	t.runtime.mu.Unlock()
	if p != nil {
		p.gate.Store(false)
	}
	if receipt != nil {
		receipt.Suspend()
	}
}

func (t *Inbound) RuntimeCloseAndWait() error {
	r := t.runtime
	if r == nil {
		return errors.New("missing TUN runtime owner")
	}
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closing = true
		operation := r.operation
		r.mu.Unlock()
		r.closeErr = tls.NewRuntimeCleanupError(errors.New("TUN owner cleanup did not complete"))
		defer close(r.closed)
		if operation != nil {
			<-operation.done
		}
		r.mu.Lock()
		physical, receipt := r.physical, r.nativeReceipt
		r.mu.Unlock()
		if physical != nil {
			physical.gate.Store(false)
		}
		if receipt != nil {
			receipt.Suspend()
		}
		if physical != nil {
			r.closeErr = physical.close()
		} else {
			r.closeErr = nil
		}
		if r.closeErr == nil && (operation == nil || !tls.IsRuntimeCleanupIncomplete(operation.err)) {
			r.closeErr = r.finishNative()
		}
		if operation != nil && tls.IsRuntimeCleanupIncomplete(operation.err) {
			r.closeErr = tls.NewRuntimeCleanupError(errors.Join(r.closeErr, operation.err))
		}
	})
	<-r.closed
	return r.closeErr
}

// runPhysical owns an actual operation until its goroutine returns. A caller's
// cancellation only ends observation; it never clears the operation or closes
// an object that the still-running constructor is using.
func (r *runtimeTunState) runPhysical(ctx context.Context, waitForPending bool, fn func() error) error {
	r.mu.Lock()
	for !r.closing && r.operation != nil {
		previous := r.operation
		select {
		case <-previous.done:
			if tls.IsRuntimeCleanupIncomplete(previous.err) {
				r.mu.Unlock()
				return previous.err
			}
		default:
			r.mu.Unlock()
			if !waitForPending {
				return errors.New("TUN physical operation still in progress")
			}
			select {
			case <-previous.done:
			case <-ctx.Done():
				return ctx.Err()
			}
			r.mu.Lock()
			continue
		}
		break
	}
	if r.closing {
		r.mu.Unlock()
		return errRuntimeTunOwnerClosing
	}
	operation := &runtimeTunOperation{done: make(chan struct{})}
	r.operation = operation
	r.mu.Unlock()
	go func() {
		operation.err = tls.NewRuntimeCleanupError(errors.New("TUN physical operation did not return"))
		defer func() {
			if recover() != nil {
				operation.err = tls.NewRuntimeCleanupError(errors.New("TUN physical operation panicked; resource retained"))
			}
			close(operation.done)
		}()
		operation.err = fn()
	}()
	select {
	case <-operation.done:
		return operation.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *Inbound) RuntimeStagePhysical(ctx context.Context) error {
	if err := t.RuntimeValidate(); err != nil {
		return err
	}
	r := t.runtime
	return r.runPhysical(ctx, false, func() error {
		r.mu.Lock()
		existing := r.physical
		r.mu.Unlock()
		if existing != nil {
			select {
			case <-existing.done:
				if existing.err != nil {
					return existing.err
				}
			default:
				return errors.New("TUN physical instance already exists")
			}
		}
		// Cancellation follows the current owner, which a route-only update
		// may hand to the next graph while the device stays in place.
		physicalContext, cancel := context.WithCancel(context.WithoutCancel(t.ctx))
		callbacks := outbound.NewRuntimeIOFence(nil)
		logger := outbound.WrapRuntimeLogger(t.logger, callbacks)
		scope := adapter.NewScope(physicalContext, logger)
		physical := &runtimeTunPhysical{scope: scope, callbacks: callbacks, cancel: cancel, release: context.AfterFunc(t.ctx, cancel), done: make(chan struct{}), nativeOwner: t}
		// Retain failed/partial physical state before invoking constructors or OS I/O.
		r.mu.Lock()
		r.physical = physical
		r.mu.Unlock()
		if err := r.openPhysical(physical); err != nil {
			return errors.Join(err, physical.close())
		}
		if physical.inbound != nil {
			if port, ok := physical.inbound.tunStack.(tun.RoutedPort); ok {
				physical.hostPort = &runtimeTunHostPort{Port: port, physical: physical}
			}
		}
		return nil
	})
}

func (t *Inbound) RuntimeSuspendPhysical(ctx context.Context) error {
	return t.runtimeSuspendPhysical(ctx, false)
}

func (t *Inbound) runtimeSuspendPhysical(ctx context.Context, waitForPending bool) error {
	if err := t.RuntimeValidate(); err != nil {
		return err
	}
	return t.runtime.runPhysical(ctx, waitForPending, func() error {
		t.runtime.mu.Lock()
		physical, receipt := t.runtime.physical, t.runtime.nativeReceipt
		t.runtime.mu.Unlock()
		if physical != nil {
			physical.gate.Store(false)
		}
		if receipt != nil {
			receipt.Suspend()
		}
		if physical == nil {
			return nil
		}
		return physical.close()
	})
}

var errRuntimeTunOwnerClosing = errors.New("TUN owner closing")

// runtimeKeepsDevice reports whether changes to a TUN with options keep its
// device and move only its routing: with linux_resolved_external another owner
// holds DNS on this interface identity, so recreating the interface would
// silently drop that DNS.
func runtimeKeepsDevice(options option.TunInboundOptions) bool {
	return C.IsLinux && !C.IsAndroid && options.LinuxResolvedExternal && len(options.RouteAddressSet) == 0 && len(options.RouteExcludeAddressSet) == 0
}

// runtimeRoutesOnly admits a change that must keep the device.
func runtimeRoutesOnly(previous, next option.TunInboundOptions) bool {
	if !runtimeKeepsDevice(previous) {
		return false
	}
	for _, options := range []*option.TunInboundOptions{&previous, &next} {
		options.AutoRedirect, options.StrictRoute = false, false
		options.IncludeInterface, options.IncludeMACAddress, options.ExcludeMACAddress, options.RouteExcludeAddress = nil, nil, nil, nil
	}
	return reflect.DeepEqual(previous, next)
}

// runtimeTakeRoutes moves from's live device to t and applies t's routing
// policy. Admission stays closed until t publishes: a graph without the new
// auto-redirect output mark must not be redirected back into the device.
// Taking from an owner without a device is a no-op, so compensation can run
// after a stage that never moved it. A canceled stage stops observing before
// its handover returns, so join from's operation within ctx first. It reports
// whether it closed the running auto-redirect, which resets its forwarded flows.
func (t *Inbound) runtimeTakeRoutes(ctx context.Context, from *Inbound) (bool, error) {
	from.runtime.mu.Lock()
	operation := from.runtime.operation
	from.runtime.mu.Unlock()
	if operation != nil {
		select {
		case <-operation.done:
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	var closedRedirect atomic.Bool
	err := t.runtime.runPhysical(ctx, false, func() error {
		from.runtime.mu.Lock()
		p := from.runtime.physical
		var err error
		if from.runtime.closing {
			err = errRuntimeTunOwnerClosing
		} else if operation := from.runtime.operation; operation != nil {
			select {
			case <-operation.done:
			default:
				err = errors.New("TUN physical operation still in progress")
			}
		}
		if err == nil && p != nil && !p.release() {
			err = errors.New("TUN physical instance is closed")
		}
		if err == nil && p != nil {
			p.gate.Store(false)
			from.runtime.physical = nil
		}
		from.runtime.mu.Unlock()
		if err != nil || p == nil {
			return err
		}
		p.release = context.AfterFunc(t.ctx, p.cancel)
		t.runtime.mu.Lock()
		t.runtime.physical = p
		t.runtime.mu.Unlock()
		redirect := p.inbound.autoRedirect
		err = p.inbound.applyRuntimeRoutes(t, p.scope)
		closedRedirect.Store(redirect != nil && p.inbound.autoRedirect != redirect)
		return err
	})
	return closedRedirect.Load(), err
}

// RuntimeShutdownPhysical stops the physical TUN before the graph drains at
// shutdown. Its accepted flows hold generation leases until the stack closes,
// so waiting for the owner to close it first never ends. Join an in-flight
// operation before closing: the startup observer may have canceled without
// stopping physical setup, which can still install persistent policy rules.
func (t *Inbound) RuntimeShutdownPhysical(ctx context.Context) error {
	if t.runtime == nil {
		return nil
	}
	err := t.runtimeSuspendPhysical(ctx, true)
	if errors.Is(err, errRuntimeTunOwnerClosing) {
		select {
		case <-t.runtime.closed:
			return t.runtime.closeErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

// RuntimeTunPublication is a prevalidated, concrete memory-only participant.
// The Box store guard excludes new graph admissions while Publish opens gates.
type RuntimeTunPublication struct {
	physical []*runtimeTunPhysical
	receipts []*adapter.RuntimeTunReceipt
}

func PrepareRuntimeTunPublication(inbounds []*Inbound) (*RuntimeTunPublication, error) {
	result := &RuntimeTunPublication{}
	for _, t := range inbounds {
		r := t.runtime
		if r == nil {
			return nil, errors.New("missing staged TUN owner")
		}
		r.mu.Lock()
		p, operation, closing := r.physical, r.operation, r.closing
		r.mu.Unlock()
		if closing || p == nil || operation == nil {
			return nil, errors.New("TUN physical preparation incomplete")
		}
		select {
		case <-operation.done:
			if operation.err != nil {
				return nil, operation.err
			}
		default:
			return nil, errors.New("TUN physical preparation still running")
		}
		select {
		case <-p.done:
			return nil, errors.New("TUN physical instance is closed")
		default:
		}
		r.mu.Lock()
		native, receipt, finalized := r.native, r.nativeReceipt, r.nativeFinalized
		r.mu.Unlock()
		if finalized {
			return nil, errors.New("native TUN preparation already finalized")
		}
		if native != nil {
			if receipt == nil || native.OwnerID() != receipt.OwnerID() {
				return nil, errors.New("native TUN owner receipt mismatch")
			}
			if err := native.Validate(); err != nil {
				return nil, err
			}
			result.receipts = append(result.receipts, receipt)
		}
		result.physical = append(result.physical, p)
	}
	return result, nil
}

func (p *RuntimeTunPublication) Publish() {
	for _, receipt := range p.receipts {
		receipt.Publish()
	}
	for _, physical := range p.physical {
		physical.gate.Store(true)
		physical.resumeQueue()
	}
}

func (p *runtimeTunPhysical) resumeQueue() {
	if ready := p.queueReady.Swap(nil); ready != nil {
		close(*ready)
	}
}

var _ inbound.RuntimePreparedInbound = (*Inbound)(nil)

func (t *Inbound) openRuntimePhysical(physical *runtimeTunPhysical) error {
	childContext := context.WithValue(physical.scope.Context(), runtimePhysicalTunKey{}, true)
	childContext = adapter.ContextWithConstructionScope(childContext, physical.scope)
	child, err := NewInbound(childContext, t.router, outbound.WrapRuntimeLogger(t.logger, physical.callbacks), t.tag, t.runtime.options)
	if err != nil {
		return errors.Join(err, physical.close())
	}
	childInbound := child.(*Inbound)
	childInbound.runtimePhysical = physical
	t.runtime.mu.Lock()
	physical.inbound = childInbound
	t.runtime.mu.Unlock()
	for _, stage := range adapter.ListStartStages {
		if err := physical.scope.Context().Err(); err != nil {
			return errors.Join(err, physical.close())
		}
		if err := physical.inbound.Start(stage, physical.scope); err != nil {
			return errors.Join(err, physical.close())
		}
	}
	return nil
}

// RuntimeReplacementSupported requires an actual optional native owner. An old
// binding's duplicate, GOOS or new header alone cannot supply this capability.
func (t *Inbound) RuntimeReplacementSupported() error {
	if err := t.RuntimeValidate(); err != nil {
		return err
	}
	if t.platformInterface != nil && t.platformInterface.UsePlatformInterface() {
		platform, ok := t.platformInterface.(adapter.RuntimeTunPlatform)
		if !ok || platform.RuntimeTunVersion() != 1 {
			return errors.New("TUN native FD/settings bridge unavailable")
		}
		t.runtime.mu.Lock()
		physical, native := t.runtime.physical, t.runtime.native
		t.runtime.mu.Unlock()
		if physical != nil && native == nil {
			return errors.New("legacy native TUN has no transferable original owner")
		}
	}
	return nil
}

// bindRuntimeNativePrevious is inventory-only and runs before old readers stop.
// Current client policy keeps exactly one native main carrier with the same tag.
func (t *Inbound) bindRuntimeNativePrevious(previous *Inbound) error {
	if t.platformInterface == nil || !t.platformInterface.UsePlatformInterface() {
		return nil
	}
	if previous == nil || previous.platformInterface != t.platformInterface || previous.tag != t.tag {
		return errors.New("native TUN replacement requires the same provider and carrier")
	}
	previous.runtime.mu.Lock()
	native, finalized := previous.runtime.native, previous.runtime.nativeFinalized
	previous.runtime.mu.Unlock()
	if native == nil || finalized {
		return errors.New("native TUN previous original owner unavailable")
	}
	t.runtime.mu.Lock()
	t.runtime.nativePrevious = native
	t.runtime.mu.Unlock()
	return nil
}

func (t *Inbound) openInterface(options *tun.Options, scope *adapter.Scope) (device tun.Tun, err error) {
	var coldNative *runtimeTunState
	closeInterface := func() error {
		if device != nil {
			if err := device.Close(); err != nil {
				return err
			}
		}
		if coldNative != nil {
			return coldNative.finishNative()
		}
		return nil
	}
	scope.Add(func() error {
		if coldNative != nil && coldNative.nativeReceipt != nil {
			coldNative.nativeReceipt.Suspend()
		}
		if t.stackShutdown != nil {
			return t.stackShutdown.closeNative(context.Background(), closeInterface)
		}
		return closeInterface()
	})
	platform := t.platformInterface
	if platform == nil || !platform.UsePlatformInterface() {
		return tun.New(*options)
	}
	if t.runtimePhysical != nil && t.runtimePhysical.nativeOwner != nil {
		owner := t.runtimePhysical.nativeOwner
		return owner.runtime.openNativeInterface(owner.platformInterface, options, t.platformOptions)
	}
	if bridge, ok := platform.(adapter.RuntimeTunPlatform); ok && bridge.RuntimeTunVersion() == 1 {
		// A Box outside the hot-update inventory still needs to retain the
		// registered bridge's original session before installing settings.
		coldNative = &runtimeTunState{}
		t.coldNative = coldNative
		return coldNative.openNativeInterface(platform, options, t.platformOptions)
	}
	return platform.OpenInterface(options, t.platformOptions)
}

func (r *runtimeTunState) openNativeInterface(platformInterface adapter.PlatformInterface, options *tun.Options, platformOptions option.TunPlatformOptions) (tun.Tun, error) {
	r.mu.Lock()
	native, previous, finalized := r.native, r.nativePrevious, r.nativeFinalized
	r.mu.Unlock()
	if finalized {
		return nil, errors.New("native TUN owner already finalized")
	}
	platform, ok := platformInterface.(adapter.RuntimeTunPlatform)
	if native == nil && (!ok || platform.RuntimeTunVersion() != 1) {
		if previous != nil {
			return nil, errors.New("native TUN original bridge lost during replacement")
		}
		// Only genuinely old bindings can use this path; registered libbox
		// bridges reject legacy OpenTun, including after quarantine.
		return platformInterface.OpenInterface(options, platformOptions)
	}
	if native == nil {
		receipt, err := adapter.NewRuntimeTunReceipt()
		if err != nil {
			return nil, err
		}
		native, err = platform.NewRuntimeTunSession(options, platformOptions, previous, receipt)
		if err != nil {
			return nil, err
		}
		if native == nil {
			return nil, errors.New("native TUN allocation returned no original owner")
		}
		// Retain the returned original owner before any platform side effect.
		r.mu.Lock()
		r.native, r.nativeReceipt = native, receipt
		r.mu.Unlock()
		if native.OwnerID() != receipt.OwnerID() {
			return nil, errors.New("native TUN allocation owner mismatch")
		}
		if err = native.Prepare(); err != nil {
			return nil, err
		}
	}
	// During compensation this is the old session, whose Abort replacement has
	// updated its actual descriptor. Never invoke legacy OpenTun to restore it.
	return native.OpenInterface(options)
}

func (r *runtimeTunState) finishNative() error {
	r.mu.Lock()
	native, receipt := r.native, r.nativeReceipt
	if native == nil {
		r.mu.Unlock()
		return nil
	}
	if r.nativeFinalized {
		err := r.nativeError
		r.mu.Unlock()
		return err
	}
	r.nativeFinalized = true
	r.nativeError = tls.NewRuntimeCleanupError(errors.New("native TUN cleanup did not complete"))
	r.mu.Unlock()
	var err error
	if receipt != nil && receipt.WasPublished() {
		err = native.Retire()
	} else {
		err = native.Abort()
	}
	if err != nil {
		err = tls.NewRuntimeCleanupError(err)
	}
	r.mu.Lock()
	r.nativeError = err
	r.mu.Unlock()
	return err
}

func (t *Inbound) RuntimeAbortNative(ctx context.Context) error {
	if err := t.RuntimeValidate(); err != nil {
		return err
	}
	return t.runtime.runPhysical(ctx, false, t.runtime.finishNative)
}

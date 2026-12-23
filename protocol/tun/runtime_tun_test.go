package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	nativeTun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
)

func runtimeTunFixture(open func(*runtimeTunPhysical) error) *Inbound {
	owner := &Inbound{ctx: context.Background(), logger: log.NewNOPFactory().Logger()}
	owner.runtime = &runtimeTunState{owner: owner, closed: make(chan struct{}), openPhysical: open}
	return owner
}

type runtimeTunObservedContext struct {
	context.Context
	waiting chan struct{}
}

func (c runtimeTunObservedContext) Done() <-chan struct{} {
	select {
	case c.waiting <- struct{}{}:
	default:
	}
	return c.Context.Done()
}

type runtimeTunHostFixture struct {
	nativeTun.Stack
	nativeTun.Port
	writes, attached, detached, reserved, released int
}

func (*runtimeTunHostFixture) RoutedPort() {}

func (p *runtimeTunHostFixture) WritePackets([][]byte) error         { p.writes++; return nil }
func (p *runtimeTunHostFixture) AttachReturn(nativeTun.Return) error { p.attached++; return nil }
func (p *runtimeTunHostFixture) DetachReturn(nativeTun.Return) error { p.detached++; return nil }
func (p *runtimeTunHostFixture) ReserveSelector(uint8, netip.AddrPort) bool {
	p.reserved++
	return true
}
func (p *runtimeTunHostFixture) ReleaseSelector(uint8, netip.AddrPort) { p.released++ }

type runtimeTunDNSFixture struct {
	nativeTun.LinuxTUN
	flushes int
}

func (d *runtimeTunDNSFixture) FlushDNSCache() { d.flushes++ }

func TestRuntimeTunStageDoesNotOpenPacketAdmission(t *testing.T) {
	var stack *runtimeTunHostFixture
	var device *runtimeTunDNSFixture
	owner := runtimeTunFixture(func(physical *runtimeTunPhysical) error {
		stack = new(runtimeTunHostFixture)
		device = new(runtimeTunDNSFixture)
		physical.inbound = &Inbound{ctx: physical.scope.Context(), runtimePhysical: physical, tunIf: device, tunStack: stack}
		return nil
	})
	defer owner.RuntimeCloseAndWait()
	if err := owner.RuntimeStagePhysical(t.Context()); err != nil {
		t.Fatal(err)
	}
	owner.FlushSystemDNSCache()
	if owner.RuntimeHostPort() != nil || device.flushes != 0 {
		t.Fatal("private stage opened host port or DNS admission")
	}
	child := owner.runtime.physical.inbound
	early := child.JudgeFlow(6, netip.MustParseAddrPort("172.19.0.1:1234"), netip.MustParseAddrPort("198.51.100.11:443"), nil)
	if early.Action != nativeTun.ActionDrop {
		t.Fatal("staged device admitted an early SYN")
	}
	publication, err := PrepareRuntimeTunPublication([]*Inbound{owner})
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	select {
	case <-early.ViewChanged:
	default:
		t.Fatal("pre-publication drop can still suppress a retransmitted SYN")
	}
	port := owner.RuntimeHostPort()
	if port == nil || owner.RuntimeHostPort() != port {
		t.Fatal("publication did not expose one stable physical port")
	}
	selector := port.(nativeTun.PortWithSelectorReservation)
	address := netip.MustParseAddrPort("192.0.2.1:1234")
	if !selector.ReserveSelector(6, address) || port.AttachReturn(nil) != nil || port.WritePackets(nil) != nil {
		t.Fatal("published host port did not admit operations")
	}
	owner.FlushSystemDNSCache()
	if err := owner.RuntimeSuspendPhysical(t.Context()); err != nil {
		t.Fatal(err)
	}
	owner.FlushSystemDNSCache()
	if owner.RuntimeHostPort() != nil || device.flushes != 1 ||
		!errors.Is(port.WritePackets(nil), net.ErrClosed) || !errors.Is(port.AttachReturn(nil), net.ErrClosed) || selector.ReserveSelector(6, address) {
		t.Fatal("suspended device still admits or DNS did not reach its active child")
	}
	select {
	case <-port.(interface{ RuntimePortRetiring() <-chan struct{} }).RuntimePortRetiring():
	default:
		t.Fatal("physical retirement was not signaled")
	}
	old := stack
	if err := owner.RuntimeStagePhysical(t.Context()); err != nil {
		t.Fatal(err)
	}
	publication, err = PrepareRuntimeTunPublication([]*Inbound{owner})
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	if fresh := owner.RuntimeHostPort(); fresh == nil || fresh == port {
		t.Fatal("restored graph reused the suspended physical port")
	}
	selector.ReleaseSelector(6, address)
	if err := port.DetachReturn(nil); err != nil {
		t.Fatal(err)
	}
	if old.writes != 1 || old.attached != 1 || old.reserved != 1 || old.detached != 1 || old.released != 1 ||
		stack.detached != 0 || stack.released != 0 {
		t.Fatal("old return or selector cleanup did not stay with its original stack")
	}
}

func TestRuntimeTunFirstPacketWaitsForPublicationOrClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := netip.MustParseAddrPort("172.19.0.1:1234")
		destination := netip.MustParseAddrPort("172.19.0.2:53")
		owner := runtimeTunFixture(func(p *runtimeTunPhysical) error {
			ready := make(chan struct{})
			p.queueReady.Store(&ready)
			p.inbound = &Inbound{ctx: p.scope.Context(), runtimePhysical: p, dnsHijackAddress: []netip.Addr{destination.Addr()}}
			return nil
		})
		defer owner.RuntimeCloseAndWait()
		for _, publish := range []bool{true, false} {
			if err := owner.RuntimeStagePhysical(t.Context()); err != nil {
				t.Fatal(err)
			}
			child := owner.runtime.physical.inbound
			if (*autoRedirectHandler)(child).JudgeFlow(6, source, destination, nil).Action != nativeTun.ActionDrop {
				t.Fatal("auto-redirect admitted a packet during startup")
			}
			result := make(chan nativeTun.FlowVerdict, 1)
			go func() { result <- child.JudgeFlow(6, source, destination, nil) }()
			synctest.Wait()
			if len(result) != 0 {
				t.Fatal("first packet was decided before publication")
			}
			if publish {
				publication, err := PrepareRuntimeTunPublication([]*Inbound{owner})
				if err != nil {
					t.Fatal(err)
				}
				publication.Publish()
				if (<-result).Action != nativeTun.ActionAccept {
					t.Fatal("first packet did not reach the published policy")
				}
			}
			if err := owner.RuntimeSuspendPhysical(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !publish && (<-result).Action != nativeTun.ActionDrop {
				t.Fatal("unpublished device admitted a packet on close")
			}
		}
	})
}

func TestRuntimeTunRouteHandoverParksNewFlows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		current, _, _, newOwner := runtimeTunRouteOwners(t)
		physical := current.activeRuntimePhysical()
		destination := netip.MustParseAddrPort("172.19.0.2:53")
		source := netip.MustParseAddrPort("172.19.0.1:1234")
		physical.inbound.dnsHijackAddress = []netip.Addr{destination.Addr()}
		next, _ := newOwner(false)
		next.runtime.options.RouteExcludeAddress = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		next.tunOptions.Inet4RouteExcludeAddress = next.runtime.options.RouteExcludeAddress
		transaction := NewRuntimeSetTransaction([]*Inbound{current}, []*Inbound{next})
		// The queue's first readiness check can miss the handover before
		// its callback reaches the actual flow admission below.
		if physical.queueReady.Load() != nil {
			t.Fatal("running queue unexpectedly has a pending handover")
		}
		if err := transaction.Stage(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer physical.close()
		result := make(chan nativeTun.FlowVerdict, 1)
		go func() { result <- physical.inbound.JudgeFlow(17, source, destination, nil) }()
		redirect := (*autoRedirectHandler)(physical.inbound)
		parked, replaced := make(chan nativeTun.FlowVerdict, 1), make(chan nativeTun.FlowVerdict, 1)
		queueCtx, closeQueue := context.WithCancel(t.Context())
		defer closeQueue()
		go func() { parked <- redirect.JudgeFlowContext(t.Context(), 17, source, destination, nil) }()
		go func() { replaced <- redirect.JudgeFlowContext(queueCtx, 17, source, destination, nil) }()
		synctest.Wait()
		if len(result) != 0 || len(parked) != 0 || len(replaced) != 0 {
			t.Fatal("first packet was decided before the route handover published")
		}
		if verdict := redirect.JudgeFlow(17, source, destination, nil); verdict.Action != nativeTun.ActionDrop {
			t.Fatal("redirect callback bypassed its own queue lifetime")
		}
		closeQueue()
		if verdict := <-replaced; verdict.Action != nativeTun.ActionDrop {
			t.Fatal("closing the old queue did not release its parked packet")
		}
		publication, err := transaction.PreparePublication()
		if err != nil {
			t.Fatal(err)
		}
		publication.Publish()
		if verdict := <-result; verdict.Action != nativeTun.ActionHijackDNS {
			t.Fatal("parked first packet did not see the published policy")
		}
		if verdict := <-parked; verdict.Action != nativeTun.ActionHijackDNS {
			t.Fatal("parked NFQUEUE first packet did not see the published policy")
		}
	})
}

func TestRuntimeTunCanceledWaitRetainsRunningConstruction(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	owner := runtimeTunFixture(func(*runtimeTunPhysical) error { close(entered); <-release; return nil })
	t.Cleanup(func() { finish(); _ = owner.RuntimeCloseAndWait() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- owner.RuntimeStagePhysical(ctx) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("constructor entry watchdog")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel observation watchdog")
	}
	owner.runtime.mu.Lock()
	physical := owner.runtime.physical
	operation := owner.runtime.operation
	owner.runtime.mu.Unlock()
	select {
	case <-physical.done:
		t.Fatal("observer cancellation destroyed in-flight construction")
	default:
	}
	if _, err := PrepareRuntimeTunPublication([]*Inbound{owner}); err == nil {
		t.Fatal("published incomplete constructor")
	}
	if err := owner.RuntimeSuspendPhysical(context.Background()); err == nil {
		t.Fatal("overlapping physical operation admitted")
	}
	if err := owner.RuntimeShutdownPhysical(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("shutdown did not respect canceled observation", err)
	}
	shutdownContext := runtimeTunObservedContext{Context: context.Background(), waiting: make(chan struct{}, 1)}
	shutdown := make(chan error, 1)
	go func() { shutdown <- owner.RuntimeShutdownPhysical(shutdownContext) }()
	select {
	case <-shutdownContext.waiting:
	case err := <-shutdown:
		t.Fatal("shutdown returned before joining the held constructor", err)
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown wait watchdog")
	}
	select {
	case <-physical.done:
		t.Fatal("shutdown closed the in-flight constructor")
	default:
	}
	finish()
	select {
	case err := <-shutdown:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown terminal watchdog")
	}
	select {
	case <-operation.done:
	default:
		t.Fatal("shutdown did not join the tracked constructor")
	}
	select {
	case <-physical.done:
	default:
		t.Fatal("shutdown did not close the tracked physical owner")
	}
}

func TestRuntimeTunFailedCandidateRestoresOldDeviceWithoutRestoringSessions(t *testing.T) {
	old := runtimeTunFixture(func(*runtimeTunPhysical) error { return nil })
	next := runtimeTunFixture(func(*runtimeTunPhysical) error { return errors.New("bind failure") })
	defer old.RuntimeCloseAndWait()
	defer next.RuntimeCloseAndWait()
	if err := old.RuntimeStagePhysical(context.Background()); err != nil {
		t.Fatal(err)
	}
	initial, err := PrepareRuntimeTunPublication([]*Inbound{old})
	if err != nil {
		t.Fatal(err)
	}
	initial.Publish()
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("expected candidate bind failure")
	}
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !transaction.AffectedSessionsReset() {
		t.Fatal("lost session interruption evidence")
	}
	old.runtime.mu.Lock()
	physical := old.runtime.physical
	old.runtime.mu.Unlock()
	if !physical.gate.Load() {
		t.Fatal("restored old physical endpoint remains closed")
	}
}

func TestRuntimeTunConstructorPanicCannotCertifyCleanup(t *testing.T) {
	owner := runtimeTunFixture(func(*runtimeTunPhysical) error { panic("constructor") })
	if err := owner.RuntimeStagePhysical(context.Background()); err == nil {
		t.Fatal("panic was not retained")
	}
	if err := owner.RuntimeCloseAndWait(); err == nil {
		t.Fatal("panic uncertainty was erased by empty cleanup")
	}
}

func TestRuntimeTunFailedStageCannotPreparePublication(t *testing.T) {
	old := runtimeTunFixture(func(*runtimeTunPhysical) error { return nil })
	next := runtimeTunFixture(func(*runtimeTunPhysical) error { return errors.New("candidate stage failed") })
	defer old.RuntimeCloseAndWait()
	defer next.RuntimeCloseAndWait()
	if err := old.RuntimeStagePhysical(context.Background()); err != nil {
		t.Fatal(err)
	}
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("failure fixture not reached")
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("failed stage created a publication participant")
	}
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !transaction.AffectedSessionsReset() {
		t.Fatal("resource restoration erased actual session reset")
	}
}

func TestRuntimeTunDuplicateInventoryCannotSuspendOldOwner(t *testing.T) {
	opens := 0
	old := runtimeTunFixture(func(*runtimeTunPhysical) error { opens++; return nil })
	defer old.RuntimeCloseAndWait()
	if err := old.RuntimeStagePhysical(context.Background()); err != nil {
		t.Fatal(err)
	}
	publication, err := PrepareRuntimeTunPublication([]*Inbound{old})
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	physical := old.runtime.physical
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{old})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("same owner admitted as previous and next")
	}
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if opens != 1 || !physical.gate.Load() || transaction.AffectedSessionsReset() {
		t.Fatal("invalid inventory touched old resource")
	}
}

type runtimeTunNativeProviderFixture struct{ adapter.PlatformInterface }

func (runtimeTunNativeProviderFixture) UsePlatformInterface() bool { return true }

func TestRuntimeTunNativeFDProviderCannotBeInferredFromCoreDuplicate(t *testing.T) {
	old := runtimeTunFixture(func(*runtimeTunPhysical) error { return nil })
	next := runtimeTunFixture(func(*runtimeTunPhysical) error { t.Error("native candidate opened"); return nil })
	defer old.RuntimeCloseAndWait()
	defer next.RuntimeCloseAndWait()
	old.platformInterface = runtimeTunNativeProviderFixture{}
	next.platformInterface = runtimeTunNativeProviderFixture{}
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil || transaction.AffectedSessionsReset() {
		t.Fatal("native provider boundary was treated as Core-owned migration", err)
	}
}

func TestRuntimeTunCancellationAfterFinalPhysicalStageIsNotPublishable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	next := runtimeTunFixture(func(*runtimeTunPhysical) error { cancel(); return nil })
	defer next.RuntimeCloseAndWait()
	transaction := NewRuntimeSetTransaction(nil, []*Inbound{next})
	if err := transaction.Stage(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("late cancellation not observed", err)
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("canceled stage published")
	}
	next.runtime.mu.Lock()
	operation, physical := next.runtime.operation, next.runtime.physical
	next.runtime.mu.Unlock()
	if operation == nil || physical == nil {
		t.Fatal("canceled constructor lost its actual operation or physical owner")
	}
	// Request cancellation ends observation; only done joins the actual constructor.
	select {
	case <-operation.done:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled constructor terminal watchdog")
	}
	if operation.err != nil {
		t.Fatal("canceled constructor did not actually complete successfully", operation.err)
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("constructor completion made canceled stage publishable")
	}
	if physical.gate.Load() {
		t.Fatal("canceled stage opened packet admission")
	}
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-physical.done:
	default:
		t.Fatal("successful compensation did not close the actual physical owner")
	}
	if physical.gate.Load() {
		t.Fatal("compensated canceled stage still admits packets")
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("compensated canceled stage published")
	}
}

func TestRuntimeTunCanceledStageCompensationRetainsPendingOperationFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	next := runtimeTunFixture(func(*runtimeTunPhysical) error {
		close(entered)
		cancel()
		<-release
		return nil
	})
	transaction := NewRuntimeSetTransaction(nil, []*Inbound{next})
	result, stageReturned := make(chan error, 1), make(chan struct{})
	t.Cleanup(func() {
		finish()
		<-stageReturned
		_ = next.RuntimeCloseAndWait()
	})
	go func() {
		defer close(stageReturned)
		result <- transaction.Stage(ctx)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("held constructor entry watchdog")
	}
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("held constructor cancellation not observed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held constructor cancel observation watchdog")
	}
	next.runtime.mu.Lock()
	operation, physical := next.runtime.operation, next.runtime.physical
	next.runtime.mu.Unlock()
	if operation == nil || physical == nil {
		t.Fatal("pending constructor lost its actual operation or physical owner")
	}
	select {
	case <-operation.done:
		t.Fatal("held constructor reported completion")
	default:
	}
	select {
	case <-physical.done:
		t.Fatal("observer cancellation closed the held physical owner")
	default:
	}
	if physical.gate.Load() {
		t.Fatal("pending canceled stage admits packets")
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("pending canceled stage published")
	}
	compensationErr := transaction.Compensate(context.Background())
	if compensationErr == nil || compensationErr.Error() != "TUN physical operation still in progress" {
		t.Fatal("prejoin compensation did not reject the actual pending operation", compensationErr)
	}
	if !transaction.compensated || transaction.compensationError != compensationErr {
		t.Fatal("prejoin compensation did not retain its actual failure")
	}
	next.runtime.mu.Lock()
	samePendingOwner := next.runtime.operation == operation && next.runtime.physical == physical
	next.runtime.mu.Unlock()
	if !samePendingOwner {
		t.Fatal("prejoin compensation replaced the pending operation or physical owner")
	}
	select {
	case <-operation.done:
		t.Fatal("prejoin compensation falsely joined the held constructor")
	default:
	}
	select {
	case <-physical.done:
		t.Fatal("prejoin compensation closed the held physical owner")
	default:
	}
	if err := transaction.Compensate(context.Background()); err != compensationErr {
		t.Fatal("repeated prejoin compensation changed the sticky failure", err)
	}
	finish()
	select {
	case <-operation.done:
	case <-time.After(5 * time.Second):
		t.Fatal("released constructor terminal watchdog")
	}
	if operation.err != nil {
		t.Fatal("released constructor failed", operation.err)
	}
	if err := transaction.Compensate(context.Background()); err != compensationErr {
		t.Fatal("actual constructor join erased the sticky compensation failure", err)
	}
	next.runtime.mu.Lock()
	sameCompletedOwner := next.runtime.operation == operation && next.runtime.physical == physical
	next.runtime.mu.Unlock()
	if !sameCompletedOwner {
		t.Fatal("sticky compensation replaced the completed operation or physical owner")
	}
	select {
	case <-physical.done:
		t.Fatal("failed compensation was silently retried after constructor join")
	default:
	}
	if physical.gate.Load() {
		t.Fatal("failed compensation opened packet admission")
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("joined constructor with failed compensation published")
	}
	if err := next.RuntimeCloseAndWait(); err != nil {
		t.Fatal("actual terminal owner cleanup failed", err)
	}
	select {
	case <-physical.done:
	default:
		t.Fatal("terminal owner close returned before physical cleanup")
	}
	if physical.gate.Load() {
		t.Fatal("closed physical owner still admits packets")
	}
}

// This fixture has separate native original and Core duplicate custody. It
// exercises the production RuntimeSet path without opening a host interface.
type runtimeNativeBridgeFixture struct {
	adapter.PlatformInterface
	sessions  []*runtimeNativeSessionFixture
	nextFD    int
	failOpen  bool
	failAbort bool
	events    []string
}

func (*runtimeNativeBridgeFixture) UsePlatformInterface() bool { return true }
func (*runtimeNativeBridgeFixture) RuntimeTunVersion() int     { return 1 }
func (b *runtimeNativeBridgeFixture) NewRuntimeTunSession(_ *nativeTun.Options, _ option.TunPlatformOptions, previous adapter.RuntimeTunSession, receipt *adapter.RuntimeTunReceipt) (adapter.RuntimeTunSession, error) {
	var old *runtimeNativeSessionFixture
	if previous != nil {
		old = previous.(*runtimeNativeSessionFixture)
	}
	session := &runtimeNativeSessionFixture{bridge: b, previous: old, receipt: receipt, failOpen: b.failOpen, failAbort: b.failAbort}
	b.sessions = append(b.sessions, session)
	return session, nil
}

type runtimeNativeSessionFixture struct {
	bridge                     *runtimeNativeBridgeFixture
	previous                   *runtimeNativeSessionFixture
	receipt                    *adapter.RuntimeTunReceipt
	fd                         int
	lastOpenedFD               int
	duplicates                 int
	failOpen, failAbort        bool
	prepared, aborted, retired bool
}

func (s *runtimeNativeSessionFixture) OwnerID() string { return s.receipt.OwnerID() }
func (s *runtimeNativeSessionFixture) Prepare() error {
	if s.previous != nil && (s.previous.duplicates != 0 || s.previous.receipt.Published()) {
		return errors.New("old Core reader has not joined")
	}
	s.bridge.events = append(s.bridge.events, "prepare")
	s.bridge.nextFD++
	s.fd = s.bridge.nextFD
	s.prepared = true
	return nil
}

func (s *runtimeNativeSessionFixture) Validate() error {
	if !s.prepared || s.aborted || s.retired {
		return errors.New("session not current")
	}
	return nil
}

func (s *runtimeNativeSessionFixture) OpenInterface(*nativeTun.Options) (nativeTun.Tun, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if s.failOpen {
		return nil, errors.New("Core duplicate/stack failure after native prepare")
	}
	s.lastOpenedFD = s.fd
	s.duplicates++
	s.bridge.events = append(s.bridge.events, "duplicate")
	return &runtimeNativeDeviceFixture{session: s}, nil
}

func (s *runtimeNativeSessionFixture) Abort() error {
	if s.duplicates != 0 {
		return errors.New("candidate Core readers not joined")
	}
	s.bridge.events = append(s.bridge.events, "abort")
	if s.failAbort {
		return errors.New("NE timeout remains quarantined")
	}
	s.aborted = true
	if s.previous != nil {
		s.bridge.nextFD++
		s.previous.fd = s.bridge.nextFD
	}
	return nil
}

func (s *runtimeNativeSessionFixture) Retire() error {
	if s.duplicates != 0 {
		return errors.New("retired before Core join")
	}
	s.bridge.events = append(s.bridge.events, "retire")
	s.retired = true
	return nil
}

type runtimeNativeDeviceFixture struct {
	session *runtimeNativeSessionFixture
	closed  bool
}

func (*runtimeNativeDeviceFixture) Read([]byte) (int, error) { return 0, errors.New("fixture") }

func (*runtimeNativeDeviceFixture) Write(p []byte) (int, error) { return len(p), nil }

func (*runtimeNativeDeviceFixture) Name() (string, error)                      { return "native-fixture", nil }
func (*runtimeNativeDeviceFixture) Start() error                               { return nil }
func (*runtimeNativeDeviceFixture) UpdateRouteOptions(nativeTun.Options) error { return nil }
func (d *runtimeNativeDeviceFixture) Close() error {
	if !d.closed {
		d.closed = true
		d.session.duplicates--
		d.session.bridge.events = append(d.session.bridge.events, "close-duplicate")
	}
	return nil
}

func runtimeNativeOwnerFixture(bridge *runtimeNativeBridgeFixture) *Inbound {
	var owner *Inbound
	owner = runtimeTunFixture(func(physical *runtimeTunPhysical) error {
		device, err := owner.runtime.openNativeInterface(bridge, &nativeTun.Options{MTU: 1500}, option.TunPlatformOptions{})
		if err != nil {
			return err
		}
		physical.scope.Add(device.Close)
		return nil
	})
	owner.platformInterface = bridge
	owner.tag = "tun-in"
	return owner
}

func TestColdStartRetainsRegisteredNativeTun(t *testing.T) {
	for _, test := range []struct {
		name     string
		failOpen bool
		publish  bool
		want     []string
	}{
		{"running", false, true, []string{"prepare", "duplicate", "close-duplicate", "retire"}},
		{"failed stack", false, false, []string{"prepare", "duplicate", "close-duplicate", "abort"}},
		{"failed duplicate", true, false, []string{"prepare", "abort"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bridge := &runtimeNativeBridgeFixture{failOpen: test.failOpen}
			// An unsupported hot-update configuration has no runtime graph.
			cold := &Inbound{platformInterface: bridge}
			scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
			device, err := cold.openInterface(&nativeTun.Options{MTU: 1500}, scope)
			if (err != nil) != test.failOpen || (device == nil) != test.failOpen {
				t.Fatalf("unexpected open result: device=%v err=%v", device, err)
			}
			if len(bridge.sessions) != 1 || bridge.sessions[0].previous != nil || cold.coldNative.nativeReceipt.Published() {
				t.Fatal("cold open did not retain one unpublished original session")
			}
			if test.publish {
				cold.coldNative.nativeReceipt.Publish()
			}
			if err := scope.Close(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(bridge.events, test.want) {
				t.Fatalf("native custody: got %v, want %v", bridge.events, test.want)
			}
		})
	}
}

func publishRuntimeNativeFixture(t *testing.T, owner *Inbound) {
	t.Helper()
	if err := owner.RuntimeStagePhysical(context.Background()); err != nil {
		t.Fatal(err)
	}
	publication, err := PrepareRuntimeTunPublication([]*Inbound{owner})
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
}

func TestRuntimeNativeFailedCandidateReopensRestoredActualDescriptor(t *testing.T) {
	bridge := &runtimeNativeBridgeFixture{}
	old := runtimeNativeOwnerFixture(bridge)
	defer old.RuntimeCloseAndWait()
	publishRuntimeNativeFixture(t, old)
	original := bridge.sessions[0]
	oldFD := original.fd
	bridge.failOpen = true
	next := runtimeNativeOwnerFixture(bridge)
	defer next.RuntimeCloseAndWait()
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("candidate failure not injected")
	}
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(bridge.sessions) != 2 || original.fd == oldFD || original.lastOpenedFD != original.fd || !original.receipt.Published() || original.duplicates != 1 || !bridge.sessions[1].aborted {
		t.Fatal("restoration did not rebuild from the updated original session")
	}
	if !transaction.AffectedSessionsReset() || !old.runtime.physical.gate.Load() {
		t.Fatal("restoration lost reset/publication facts")
	}
	if err := next.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	if original.retired {
		t.Fatal("candidate cleanup retired the restored old native owner")
	}
}

func TestRuntimeNativePublicationAndRetirementKeepSeparateOriginalCustody(t *testing.T) {
	bridge := &runtimeNativeBridgeFixture{}
	old := runtimeNativeOwnerFixture(bridge)
	defer old.RuntimeCloseAndWait()
	publishRuntimeNativeFixture(t, old)
	next := runtimeNativeOwnerFixture(bridge)
	defer next.RuntimeCloseAndWait()
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	candidate := bridge.sessions[1]
	if candidate.receipt.Published() || bridge.sessions[0].receipt.Published() || bridge.sessions[0].retired {
		t.Fatal("private stage published or retired native custody")
	}
	publication, err := transaction.PreparePublication()
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	if !candidate.receipt.Published() {
		t.Fatal("Core publication receipt not set")
	}
	if err := old.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	if !bridge.sessions[0].retired || candidate.retired || candidate.duplicates != 1 {
		t.Fatal("old retirement touched new original")
	}
	if err := next.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	if !candidate.retired || candidate.duplicates != 0 {
		t.Fatal("Stop failed to join and retire exact published owner")
	}
}

func TestRuntimeNativeUnknownAbortCannotReopenOldOrPublishCandidate(t *testing.T) {
	bridge := &runtimeNativeBridgeFixture{}
	old := runtimeNativeOwnerFixture(bridge)
	defer old.RuntimeCloseAndWait()
	publishRuntimeNativeFixture(t, old)
	bridge.failOpen = true
	bridge.failAbort = true
	next := runtimeNativeOwnerFixture(bridge)
	defer next.RuntimeCloseAndWait()
	transaction := NewRuntimeSetTransaction([]*Inbound{old}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("failure not injected")
	}
	if err := transaction.Compensate(context.Background()); err == nil {
		t.Fatal("unknown abort treated as restored")
	}
	if bridge.sessions[0].duplicates != 0 || old.runtime.physical.gate.Load() {
		t.Fatal("old device reopened while native owner unknown")
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("unknown candidate published")
	}
	if err := next.RuntimeCloseAndWait(); err == nil {
		t.Fatal("cleanup erased native uncertainty")
	}
}

type runtimeTunRouteDeviceFixture struct {
	nativeTun.Tun
	applied []nativeTun.Options
	fail    bool
	entered chan struct{}
	release chan struct{}
}

func (d *runtimeTunRouteDeviceFixture) UpdateRouteOptions(options nativeTun.Options) error {
	if d.release != nil {
		d.entered <- struct{}{}
		<-d.release
	}
	if d.fail && options.AutoRedirectMarkMode {
		return errors.New("route update failure")
	}
	d.applied = append(d.applied, options)
	return nil
}

type runtimeTunRedirectPlatformFixture struct {
	adapter.PlatformInterface
	created, closed int
	failClose       bool
}

func (p *runtimeTunRedirectPlatformFixture) CreateAutoRedirect(adapter.AutoRedirectOptions) (adapter.AutoRedirectSession, error) {
	p.created++
	return runtimeTunRedirectSessionFixture{p}, nil
}

type runtimeTunRedirectSessionFixture struct {
	platform *runtimeTunRedirectPlatformFixture
}

func (s runtimeTunRedirectSessionFixture) Close() error {
	if s.platform.failClose {
		return errors.New("auto-redirect close failure")
	}
	s.platform.closed++
	return nil
}
func (runtimeTunRedirectSessionFixture) UpdateRouteAddressSet() error { return nil }

type runtimeTunNetworkFixture struct{ adapter.NetworkManager }

func (runtimeTunNetworkFixture) InterfaceFinder() control.InterfaceFinder { return nil }

// runtimeTunRouteOwners publishes a degraded (lo-only) owner whose device
// helper-managed resolved DNS would be lost by recreating the interface.
func runtimeTunRouteOwners(t *testing.T) (*Inbound, *runtimeTunRouteDeviceFixture, *runtimeTunRedirectPlatformFixture, func(bool) (*Inbound, context.CancelFunc)) {
	if !C.IsLinux || C.IsAndroid {
		t.Skip("route-only TUN handover is Linux only")
	}
	device, platform := new(runtimeTunRouteDeviceFixture), new(runtimeTunRedirectPlatformFixture)
	newOwner := func(full bool) (*Inbound, context.CancelFunc) {
		owner := runtimeTunFixture(func(*runtimeTunPhysical) error { return errors.New("route-only change reopened the device") })
		ctx, cancel := context.WithCancel(context.Background())
		owner.ctx = ctx
		owner.runtime.options = option.TunInboundOptions{InterfaceName: "polaris-tun0", AutoRoute: true, StrictRoute: true, LinuxResolvedExternal: true, IncludeInterface: []string{"lo"}}
		owner.tunOptions = nativeTun.Options{Name: "polaris-tun0", AutoRoute: true, StrictRoute: true, IncludeInterface: []string{"lo"}}
		if full {
			owner.runtime.options.IncludeInterface, owner.runtime.options.AutoRedirect = nil, true
			owner.tunOptions.IncludeInterface, owner.tunOptions.AutoRedirectMarkMode = nil, true
			owner.enableAutoRedirect, owner.usePlatformAutoRedirect = true, true
		}
		owner.keepsDevice = runtimeKeepsDevice(owner.runtime.options)
		t.Cleanup(func() { _ = owner.RuntimeCloseAndWait() })
		return owner, cancel
	}
	first, _ := newOwner(false)
	first.runtime.openPhysical = func(physical *runtimeTunPhysical) error {
		physical.inbound = &Inbound{
			ctx: physical.scope.Context(), logger: first.logger, runtimePhysical: physical, tunIf: device,
			platformInterface: platform, networkManager: runtimeTunNetworkFixture{}, tunOptions: first.tunOptions,
		}
		return nil
	}
	if err := first.RuntimeStagePhysical(context.Background()); err != nil {
		t.Fatal(err)
	}
	publication, err := PrepareRuntimeTunPublication([]*Inbound{first})
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	return first, device, platform, newOwner
}

func TestRuntimeTunRoutesOnlyKeepsDeviceAcrossAutoRedirectToggles(t *testing.T) {
	current, device, platform, newOwner := runtimeTunRouteOwners(t)
	physical := current.activeRuntimePhysical()
	// Conntrack tracks forwarded flows throughout: the hold is taken while the
	// previous auto-redirect still runs and released once the next one runs.
	var held int
	previousHold := holdConntrackHooks
	holdConntrackHooks = func(string) (func() error, error) {
		if platform.created-platform.closed != 1 {
			t.Error("conntrack hold taken after the previous auto-redirect closed")
		}
		held++
		return func() error {
			if platform.created-platform.closed != 1 {
				t.Error("conntrack hold released before the next auto-redirect started")
			}
			held--
			return nil
		}, nil
	}
	t.Cleanup(func() { holdConntrackHooks = previousHold })
	var cancelCurrent context.CancelFunc
	for step, full := range []bool{true, false, true} {
		next, cancelNext := newOwner(full)
		transaction := NewRuntimeSetTransaction([]*Inbound{current}, []*Inbound{next})
		if err := transaction.Stage(context.Background()); err != nil {
			t.Fatal(step, err)
		}
		if physical.gate.Load() {
			t.Fatal(step, "admission opened before the next graph published")
		}
		publication, err := transaction.PreparePublication()
		if err != nil {
			t.Fatal(step, err)
		}
		publication.Publish()
		if next.activeRuntimePhysical() != physical {
			t.Fatal(step, "route-only change replaced the device")
		}
		// Closing the previous auto-redirect resets its forwarded flows.
		if transaction.AffectedSessionsReset() != (step == 1) {
			t.Fatal(step, "session reset misreported")
		}
		// Retiring the previous graph must neither close nor cancel the device.
		if err := current.RuntimeCloseAndWait(); err != nil || physical.scope.Context().Err() != nil {
			t.Fatal(step, "previous owner retirement closed the device", err)
		}
		if cancelCurrent != nil {
			cancelCurrent()
			runtimeTunRequireOpen(t, physical, "previous owner cancellation closed the device")
		}
		applied := device.applied[len(device.applied)-1]
		if applied.AutoRedirectMarkMode != full || (len(applied.IncludeInterface) == 0) != full || !applied.StrictRoute {
			t.Fatalf("%d: applied %+v", step, applied)
		}
		redirecting := physical.inbound.autoRedirect != nil
		if redirecting != full || platform.created-platform.closed != map[bool]int{true: 1, false: 0}[full] {
			t.Fatalf("%d: auto-redirect active=%v created=%d closed=%d", step, redirecting, platform.created, platform.closed)
		}
		if held != map[bool]int{true: 0, false: 1}[full] {
			t.Fatalf("%d: %d conntrack holds", step, held)
		}
		current, cancelCurrent = next, cancelNext
	}
}

// AfterFunc runs asynchronously: give a stray cancellation time to land.
func runtimeTunRequireOpen(t *testing.T, physical *runtimeTunPhysical, message string) {
	t.Helper()
	select {
	case <-physical.scope.Context().Done():
		t.Fatal(message)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestRuntimeTunRoutesOnlyWindowsExclusions(t *testing.T) {
	if !C.IsWindows {
		t.Skip("Wintun")
	}
	device := new(runtimeTunRouteDeviceFixture)
	previous := runtimeTunFixture(func(p *runtimeTunPhysical) error {
		p.inbound = &Inbound{tunIf: device, tunOptions: nativeTun.Options{AutoRoute: true}}
		return nil
	})
	defer previous.RuntimeCloseAndWait()
	previous.runtime.options.AutoRoute = true
	publishRuntimeNativeFixture(t, previous)
	physical := previous.activeRuntimePhysical()
	next := runtimeTunFixture(func(*runtimeTunPhysical) error { return errors.New("reopened Wintun") })
	defer next.RuntimeCloseAndWait()
	next.runtime.options.AutoRoute = true
	next.runtime.options.RouteExcludeAddress = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fc00::/7")}
	next.tunOptions.Inet4RouteExcludeAddress = next.runtime.options.RouteExcludeAddress[:1]
	next.tunOptions.Inet6RouteExcludeAddress = next.runtime.options.RouteExcludeAddress[1:]
	tx := NewRuntimeSetTransaction([]*Inbound{previous}, []*Inbound{next})
	next.runtime.options.StrictRoute = true
	if tx.KeepsWindowsDevice() {
		t.Fatal("firewall change admitted as a prefix edit")
	}
	next.runtime.options.StrictRoute = false
	if err := tx.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tx.AffectedSessionsReset() || previous.activeRuntimePhysical() != physical || len(device.applied) != 2 {
		t.Fatal("rollback failed to retain Wintun")
	}
	if len(device.applied[0].Inet4RouteExcludeAddress) != 1 || len(device.applied[0].Inet6RouteExcludeAddress) != 1 ||
		len(device.applied[1].Inet4RouteExcludeAddress)+len(device.applied[1].Inet6RouteExcludeAddress) != 0 {
		t.Fatal("both families must move and return")
	}
}

func TestRuntimeTunRoutesOnlyFailureRestoresPreviousRoutes(t *testing.T) {
	previous, device, platform, newOwner := runtimeTunRouteOwners(t)
	physical := previous.activeRuntimePhysical()
	device.fail = true
	next, cancelNext := newOwner(true)
	transaction := NewRuntimeSetTransaction([]*Inbound{previous}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("expected route update failure")
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("failed route update is publishable")
	}
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The discarded candidate's owner no longer cancels the restored device.
	cancelNext()
	runtimeTunRequireOpen(t, physical, "discarded candidate cancellation closed the device")
	if previous.activeRuntimePhysical() != physical || transaction.AffectedSessionsReset() {
		t.Fatal("compensation did not return the live device to the previous owner")
	}
	applied := device.applied[len(device.applied)-1]
	if applied.AutoRedirectMarkMode || len(applied.IncludeInterface) != 1 || platform.created != 0 {
		t.Fatalf("previous routes not restored: %+v created=%d", applied, platform.created)
	}
}

func TestRuntimeTunRoutesOnlyCanceledStageCompensatesAfterHandover(t *testing.T) {
	previous, device, _, newOwner := runtimeTunRouteOwners(t)
	physical := previous.activeRuntimePhysical()
	device.entered, device.release = make(chan struct{}, 2), make(chan struct{})
	next, _ := newOwner(true)
	transaction := NewRuntimeSetTransaction([]*Inbound{previous}, []*Inbound{next})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-device.entered
		cancel()
	}()
	if err := transaction.Stage(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("stage did not stop observing the canceled handover:", err)
	}
	// The handover is still installing routes when compensation starts.
	time.AfterFunc(20*time.Millisecond, func() { close(device.release) })
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal("compensation did not join the canceled handover:", err)
	}
	if err := next.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	if transaction.AffectedSessionsReset() {
		t.Fatal("closing the unpublished redirect counted as an active reset")
	}
	if previous.activeRuntimePhysical() != physical {
		t.Fatal("compensation did not return the live device to the previous owner")
	}
	runtimeTunRequireOpen(t, physical, "aborting the candidate closed the device")
}

func TestRuntimeTunRoutesOnlyFailedRedirectCloseRebuildsPrevious(t *testing.T) {
	current, _, platform, newOwner := runtimeTunRouteOwners(t)
	physical := current.activeRuntimePhysical()
	full, _ := newOwner(true)
	transaction := NewRuntimeSetTransaction([]*Inbound{current}, []*Inbound{full})
	if err := transaction.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	publication, err := transaction.PreparePublication()
	if err != nil {
		t.Fatal(err)
	}
	publication.Publish()
	platform.failClose = true
	next, _ := newOwner(false)
	transaction = NewRuntimeSetTransaction([]*Inbound{full}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err == nil {
		t.Fatal("expected auto-redirect close failure")
	}
	platform.failClose = false
	if err := transaction.Compensate(context.Background()); err != nil {
		t.Fatal("compensation did not rebuild the previous auto-redirect:", err)
	}
	if full.activeRuntimePhysical() != physical || physical.inbound.autoRedirect == nil || platform.created != 2 || platform.closed != 0 {
		t.Fatalf("previous auto-redirect not rebuilt: created=%d closed=%d", platform.created, platform.closed)
	}
	// The failed cleanup stays debt of the device, which still closes the
	// rebuilt auto-redirect.
	if err := physical.close(); err == nil || platform.closed != 1 {
		t.Fatalf("device close lost the cleanup debt: %v closed=%d", err, platform.closed)
	}
}

func TestRuntimeTunRoutesOnlyFailedCompensationClosesWithCandidate(t *testing.T) {
	previous, _, platform, newOwner := runtimeTunRouteOwners(t)
	physical := previous.activeRuntimePhysical()
	next, _ := newOwner(true)
	transaction := NewRuntimeSetTransaction([]*Inbound{previous}, []*Inbound{next})
	if err := transaction.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, released := runtimeTunNATHoldFixture(t)
	if err := physical.inbound.holdNAT(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Stop closes the previous owner before the candidate is aborted.
	if err := previous.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	first := transaction.Compensate(context.Background())
	if first == nil || transaction.Compensate(context.Background()) != first {
		t.Fatal("compensation into a closed owner must fail once and stay failed:", first)
	}
	if _, err := transaction.PreparePublication(); err == nil {
		t.Fatal("candidate publishable after failed compensation")
	}
	if err := next.RuntimeCloseAndWait(); err != nil {
		t.Fatal(err)
	}
	if physical.scope.Context().Err() == nil || platform.created != platform.closed || *released != 1 {
		t.Fatalf("candidate close did not release the device: created=%d closed=%d", platform.created, platform.closed)
	}
}

// runtimeTunNATHoldFixture stands in for the nftables NAT hold.
func runtimeTunNATHoldFixture(t *testing.T) (taken, released *int) {
	taken, released = new(int), new(int)
	previous := holdNATHooks
	holdNATHooks = func(string) (func() error, error) {
		*taken++
		return func() error { *released++; return nil }, nil
	}
	t.Cleanup(func() { holdNATHooks = previous })
	return taken, released
}

// runtimeTunKeeperFixture stands in for a redirect server with or without
// local flows to keep.
type runtimeTunKeeperFixture struct {
	nativeTun.AutoRedirect
	local          bool
	closed         func()
	routesReleased int
}

func (k *runtimeTunKeeperFixture) KeepLocalConnections(closed func()) func() error {
	k.closed = closed
	if !k.local || closed == nil {
		return nil
	}
	return func() error { k.routesReleased++; return nil }
}

func TestRuntimeTunRoutesOnlyHoldsNATOnlyForKeptFlows(t *testing.T) {
	for _, test := range []struct {
		name            string
		local, shutdown bool
	}{
		{name: "no local flows"},
		{name: "last kept flow ends", local: true},
		{name: "device closes first", local: true, shutdown: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			taken, released := runtimeTunNATHoldFixture(t)
			current, _, _, newOwner := runtimeTunRouteOwners(t)
			physical := current.activeRuntimePhysical()
			keeper := new(runtimeTunKeeperFixture)
			for step, full := range []bool{true, false} {
				next, _ := newOwner(full)
				transaction := NewRuntimeSetTransaction([]*Inbound{current}, []*Inbound{next})
				if !full {
					keeper.AutoRedirect, keeper.local = physical.inbound.autoRedirect, test.local
					physical.inbound.autoRedirect = keeper
				}
				if err := transaction.Stage(context.Background()); err != nil {
					t.Fatal(step, err)
				}
				publication, err := transaction.PreparePublication()
				if err != nil {
					t.Fatal(step, err)
				}
				publication.Publish()
				current = next
			}
			want := map[bool]int{true: 1, false: 0}[test.local]
			if *taken != want || *released != 0 || keeper.routesReleased != 0 {
				t.Fatalf("hold taken=%d released=%d routes released=%d", *taken, *released, keeper.routesReleased)
			}
			if !test.local {
				return
			}
			if test.shutdown {
				if err := current.RuntimeShutdownPhysical(context.Background()); err != nil || *released != 1 || keeper.routesReleased != 1 {
					t.Fatal("shutdown kept the NAT hold:", err)
				}
			}
			// The closed redirect server reports its last kept flow ending.
			keeper.closed()
			if *released != 1 || keeper.routesReleased != 1 || physical.inbound.natHold != nil {
				t.Fatalf("hold released=%d routes released=%d after the last kept flow", *released, keeper.routesReleased)
			}
		})
	}
}

// runtimeTunReplacerFixture stands in for an nftables auto-redirect that
// replaces its rules in place. Its replacement fails at the rules, leaving
// the previous ones, or at the fallback routes, after replacing the rules.
type runtimeTunReplacerFixture struct {
	nativeTun.AutoRedirect
	replaced    int
	fail        string
	ownerClosed bool
	previous    []*nativeTun.Options
	activeFlow  bool
	cleanupErr  error
}

func (r *runtimeTunReplacerFixture) ResetReclassified(previous *nativeTun.Options, _ nativeTun.Stack) (bool, error) {
	r.previous = append(r.previous, previous)
	return r.activeFlow, r.cleanupErr
}

func (r *runtimeTunReplacerFixture) RulesOwnerClosed() bool {
	return r.ownerClosed
}

func (r *runtimeTunReplacerFixture) ReplaceRules() (bool, error) {
	r.replaced++
	if r.ownerClosed {
		return false, errors.New("nftables owner is closed")
	}
	switch r.fail {
	case "build":
		r.ownerClosed = true
		return false, errors.New("nftables table construction failed")
	case "rules":
		return false, errors.New("rule replacement failure")
	case "routes":
		return true, errors.New("fallback route failure")
	}
	return true, nil
}

func TestRuntimeTunRoutesOnlyReplacesAutoRedirectRulesInPlace(t *testing.T) {
	for _, fail := range []string{"", "build", "rules", "routes", "rollback", "conntrack", "rollback conntrack"} {
		t.Run(map[string]string{"": "replaced", "build": "failed table build closes owner", "rules": "failed rules", "routes": "failed routes", "rollback": "failed compensation", "conntrack": "unconfirmed flow cleanup", "rollback conntrack": "unconfirmed rollback flow cleanup"}[fail], func(t *testing.T) {
			taken, _ := runtimeTunNATHoldFixture(t)
			current, device, platform, newOwner := runtimeTunRouteOwners(t)
			physical := current.activeRuntimePhysical()
			full, _ := newOwner(true)
			transaction := NewRuntimeSetTransaction([]*Inbound{current}, []*Inbound{full})
			if err := transaction.Stage(context.Background()); err != nil {
				t.Fatal(err)
			}
			publication, err := transaction.PreparePublication()
			if err != nil {
				t.Fatal(err)
			}
			publication.Publish()
			// Both full owners use the nftables backend.
			replacer := &runtimeTunReplacerFixture{AutoRedirect: physical.inbound.autoRedirect, fail: fail, activeFlow: fail == "routes" || fail == "rollback" || fail == "conntrack"}
			if fail == "conntrack" {
				replacer.cleanupErr = errors.New("conntrack deletion denied")
			}
			physical.inbound.autoRedirect = replacer
			physical.inbound.usePlatformAutoRedirect, full.usePlatformAutoRedirect = false, false
			next, _ := newOwner(true)
			next.usePlatformAutoRedirect = false
			next.tunOptions.ExcludeMACAddress = []net.HardwareAddr{{2, 0, 0, 0, 0, 0x0a}}
			transaction = NewRuntimeSetTransaction([]*Inbound{full}, []*Inbound{next})
			err = transaction.Stage(context.Background())
			wait := physical.queueReady.Load()
			if wait == nil {
				t.Fatal("reclassified flow would reach an unpublished graph")
			}
			if fail == "build" {
				if err == nil || !replacer.ownerClosed {
					t.Fatal("table build did not fail and close its nftables owner", err)
				}
				if physical.inbound.autoRedirect != nil || platform.closed != 1 {
					t.Fatal("closed nftables owner would be reused during compensation")
				}
				// Use the existing in-memory constructor for the restored redirect.
				full.usePlatformAutoRedirect = true
				if err := transaction.Compensate(context.Background()); err != nil {
					t.Fatal("compensation did not rebuild the previous redirect", err)
				}
				applied := device.applied[len(device.applied)-1]
				if full.activeRuntimePhysical() != physical || physical.inbound.autoRedirect == nil ||
					platform.created != 2 || platform.closed != 1 || len(applied.ExcludeMACAddress) != 0 ||
					physical.queueReady.Load() != nil || replacer.replaced != 1 {
					t.Fatal("compensation did not restore the previous policy on the same device")
				}
				return
			}
			if fail == "rollback conntrack" {
				if err != nil || transaction.ReclassificationError() != nil {
					t.Fatal("staging should complete before injecting rollback failure", err, transaction.ReclassificationError())
				}
				replacer.activeFlow = true
				replacer.cleanupErr = errors.New("conntrack deletion denied during rollback")
				if err := transaction.Compensate(context.Background()); err != nil || !errors.Is(transaction.ReclassificationError(), replacer.cleanupErr) {
					t.Fatal("rollback lost flow cleanup error", err, transaction.ReclassificationError())
				}
				if full.activeRuntimePhysical() != physical || physical.queueReady.Load() != nil || len(device.applied[len(device.applied)-1].ExcludeMACAddress) != 0 {
					t.Fatal("rollback did not restore the old routes and resume admission")
				}
				if !transaction.AffectedSessionsReset() {
					t.Fatal("rollback lost the targeted flow reset")
				}
				if err := transaction.Compensate(context.Background()); err != nil || !errors.Is(transaction.ReclassificationError(), replacer.cleanupErr) || replacer.replaced != 2 {
					t.Fatal("repeated compensation did not preserve the original result", err)
				}
				return
			}
			if fail == "rollback" {
				if err != nil {
					t.Fatal(err)
				}
				replacer.fail = "rules"
				if transaction.Compensate(context.Background()) == nil || physical.gate.Load() {
					t.Fatal("failed compensation admitted new flows")
				}
				if !transaction.AffectedSessionsReset() {
					t.Fatal("failed compensation lost the reset during staging")
				}
				select {
				case <-*wait:
				default:
					t.Fatal("failed compensation stranded the reader")
				}
				return
			}
			publishable := fail == "" || fail == "conntrack"
			if !publishable {
				if err == nil {
					t.Fatal("expected rule replacement failure")
				}
				// Compensation replaces the rules again with the previous options.
				replacer.fail = ""
				if err = transaction.Compensate(context.Background()); err != nil || full.activeRuntimePhysical() != physical {
					t.Fatal("compensation did not return the device:", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			wantMAC := map[bool]int{true: 1}[publishable]
			if replacer.replaced != 1+map[string]int{"rules": 1, "routes": 1}[fail] || physical.inbound.autoRedirect != replacer || len(physical.inbound.tunOptions.ExcludeMACAddress) != wantMAC {
				t.Fatalf("rules not replaced in place: replaced=%d excluded=%d", replacer.replaced, len(physical.inbound.tunOptions.ExcludeMACAddress))
			}
			if platform.created != 1 || platform.closed != 0 || *taken != 0 {
				t.Fatalf("auto-redirect rebuilt: created=%d closed=%d hold=%d", platform.created, platform.closed, *taken)
			}
			if applied := device.applied[len(device.applied)-1]; len(applied.ExcludeMACAddress) != wantMAC {
				t.Fatalf("device routes %+v", applied)
			}
			if transaction.AffectedSessionsReset() != replacer.activeFlow {
				t.Fatal("in-place flow reset misreported")
			}
			// Only the applied rules reset: failed rules left the previous
			// ones, which compensation compares with themselves, while rules
			// replaced before failed routes are those compensation leaves.
			if len(replacer.previous) != 1 || len(replacer.previous[0].ExcludeMACAddress) != map[string]int{"routes": 1}[fail] {
				t.Fatalf("resets compared with %d previous options, excluded %v", len(replacer.previous), replacer.previous)
			}
			if publishable {
				if got := transaction.ReclassificationError(); got != replacer.cleanupErr {
					t.Fatalf("conntrack cleanup error got %v, want %v", got, replacer.cleanupErr)
				}
				publication, err = transaction.PreparePublication()
				if err != nil {
					t.Fatal(err)
				}
				publication.Publish()
				select {
				case <-*wait:
				default:
					t.Fatal("publication did not resume the queue")
				}
			}
			if physical.queueReady.Load() != nil {
				t.Fatal("queue still waiting after publication or compensation")
			}
		})
	}
}

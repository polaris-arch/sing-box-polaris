package device

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
)

func fixtureRuntimeClient() *RuntimeClient {
	ctx, cancel := context.WithCancel(context.Background())
	return &RuntimeClient{ctx: ctx, cancel: cancel, Scope: adapter.NewScope(ctx, log.NewNOPFactory().Logger()), Callbacks: outbound.NewRuntimeIOFence(nil), carriers: outbound.NewRuntimeIOFenceSet(), closeDone: make(chan struct{})}
}

func TestRuntimeClientPublicationRequiresCompletedStage(t *testing.T) {
	r := fixtureRuntimeClient()
	defer r.close()
	if _, err := r.RuntimePreparePublication(); err == nil {
		t.Fatal("unprepared client admitted")
	}
	r.stageDone = make(chan struct{})
	r.staged = true
	close(r.stageDone)
	physical := new(sessionPhysical)
	physical.connected.Store(true)
	r.physical = physical
	publish, err := r.RuntimePreparePublication()
	if err != nil {
		t.Fatal(err)
	}
	if r.gate.Load() || r.ingress.Load() {
		t.Fatal("prepare published")
	}
	publish()
	if !r.gate.Load() || !r.ingress.Load() {
		t.Fatal("publication missing")
	}
	r.RuntimeStop()
	if r.ingress.Load() || !r.gate.Load() {
		t.Fatal("retirement stopped retained flows")
	}
}

type sessionPhysical struct {
	RuntimeClientPhysical
	connected atomic.Bool
}

func (p *sessionPhysical) Connected() bool { return p.connected.Load() }

func (p *sessionPhysical) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (p *sessionPhysical) WaitHandoff(context.Context) error { return context.DeadlineExceeded }

func TestRestoredRuntimeClientOutlivesUnreachableServer(t *testing.T) {
	restored := fixtureRuntimeClient()
	restored.physical = new(sessionPhysical)
	r := fixtureRuntimeClient()
	r.construction = t.Context()
	r.handoff = &runtimeClientHandoff{open: func(context.Context) (*RuntimeClient, error) { return restored, nil }}
	if err := r.RuntimeRestorePhysical(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("restoration hid the unreachable server: %v", err)
	}
	defer restored.close()
	leave, err := r.active().Acquire()
	if err != nil {
		t.Fatal("restored client closed instead of reconnecting:", err)
	}
	leave()
}

func TestReplacedRuntimeClientClosesWithItsSession(t *testing.T) {
	closed := func(r *RuntimeClient, timeout time.Duration) bool {
		select {
		case <-r.closeDone:
			return true
		case <-time.After(timeout):
			return false
		}
	}
	physical := new(sessionPhysical)
	physical.connected.Store(true)
	r := fixtureRuntimeClient()
	defer r.close()
	r.physical = physical
	r.RuntimeStop()
	path, session := outbound.NewRuntimeIOFence(nil), outbound.NewRuntimeIOFence(nil)
	go r.watchCarrier(path)
	go r.watchCarrier(session)
	_ = path.Close()
	if closed(r, 50*time.Millisecond) {
		t.Fatal("replaced client dropped the flows of a live session")
	}
	physical.connected.Store(false)
	_ = session.Close()
	if !closed(r, 5*time.Second) {
		t.Fatal("replaced client stayed open to reconnect")
	}

	disconnected := fixtureRuntimeClient()
	disconnected.physical = new(sessionPhysical)
	disconnected.RuntimeStop()
	if !closed(disconnected, 5*time.Second) {
		t.Fatal("client replaced while reconnecting stayed open")
	}
}

func TestRuntimeClientPortRetiresWithActivePhysical(t *testing.T) {
	first, second := fixtureRuntimeClient(), fixtureRuntimeClient()
	defer second.close()
	first.handoff = &runtimeClientHandoff{}
	retiring := first.RuntimePortRetiring()
	_ = first.close()
	select {
	case <-retiring:
	default:
		t.Fatal("closed physical client kept its return path")
	}
	first.handoff.active.Store(second)
	select {
	case <-first.RuntimePortRetiring():
		t.Fatal("restored physical client inherited the retired return path")
	default:
	}
}

func TestRuntimeClientJoinsCallbacksBeforeDeviceCleanup(t *testing.T) {
	r := fixtureRuntimeClient()
	leave, err := r.Callbacks.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	nativeClosed := make(chan struct{})
	r.nativeClose = func() error { close(nativeClosed); return nil }
	deviceClosed := make(chan struct{})
	r.Scope.Add(func() error { close(deviceClosed); return nil })
	done := make(chan struct{})
	go func() { defer close(done); _ = r.close() }()
	select {
	case <-nativeClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("native stop not requested")
	}
	select {
	case <-deviceClosed:
		t.Fatal("device destroyed while callback admitted")
	default:
	}
	leave()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callback completion not joined")
	}
	select {
	case <-deviceClosed:
	default:
		t.Fatal("device cleanup missing")
	}
}

func TestRuntimeClientLateNativeConstructorCompensates(t *testing.T) {
	r := fixtureRuntimeClient()
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	calls := 0
	failure := errors.New("native close failed")
	err := r.InstallNative(func() error { calls++; return failure })
	if calls != 1 || !tls.IsRuntimeCleanupIncomplete(err) {
		t.Fatal("late constructor lost cleanup uncertainty")
	}
}

func TestRuntimeClientNativeCloseResult(t *testing.T) {
	closedTLS := errors.Join(outbound.ErrRuntimeClosePending, fmt.Errorf("close-notify: %w", net.ErrClosed))
	failure := errors.New("native close failed")
	for _, test := range []struct {
		name    string
		native  error
		carrier error
		wantErr bool
	}{
		{name: "joined close", native: closedTLS},
		{name: "native failure", native: errors.Join(closedTLS, failure), wantErr: true},
		{name: "carrier failure", native: closedTLS, carrier: failure, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := fixtureRuntimeClient()
			creation, err := r.carriers.Begin()
			if err != nil {
				t.Fatal(err)
			}
			err = creation.Register(outbound.NewRuntimeIOFence(func() error { return test.carrier }))
			creation.Done()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			r.nativeClose = func() error { calls++; return test.native }
			first := r.close()
			if (first != nil) != test.wantErr || (test.wantErr && !tls.IsRuntimeCleanupIncomplete(first)) {
				t.Fatalf("native cleanup result: %v", first)
			}
			if r.close() != first || calls != 1 {
				t.Fatal("native cleanup result changed")
			}
		})
	}
}

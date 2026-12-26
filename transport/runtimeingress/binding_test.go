package runtimeingress

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/runtimeingresstest"
	N "github.com/sagernet/sing/common/network"
)

type ingressTestContextKey struct{}

var bindingConstructors = map[string]func(context.Context, func() error) (*Binding, func(), error){
	"callback": NewBinding,
	"server":   NewServerBinding,
}

func TestRuntimeIngressCallbackPinsExactGraphAndCleanup(t *testing.T) {
	for name, construct := range bindingConstructors {
		t.Run(name, func(t *testing.T) {
			f := runtimeingresstest.NewFixture()
			construction, scope := runtimeingresstest.Construction(f)
			closeEntered := make(chan struct{})
			state, finish, err := construct(construction, func() error { close(closeEntered); return nil })
			finish()
			if err != nil {
				t.Fatal(err)
			}
			ctx, graph := f.Context()
			owned, release, err := state.EnterRuntimeIngress(ctx)
			if err != nil {
				t.Fatal(err)
			}
			graph.Release()
			// This continuation remains usable after its original incoming handle retires.
			_, nestedRelease, err := state.EnterRuntimeIngress(owned)
			if err != nil {
				t.Fatal(err)
			}
			nestedRelease()
			done := make(chan struct{})
			go func() { _ = scope.Close(); close(done) }()
			runtimeingresstest.Wait(t, closeEntered)
			runtimeingresstest.Pending(t, done)
			if _, _, err := state.EnterRuntimeIngress(owned); err == nil {
				t.Fatal("sealed callback boundary reopened")
			}
			release()
			release()
			runtimeingresstest.Wait(t, done)
			if f.Graphs.Load() != 0 || f.Resources.Load() != 0 || f.SourceAcquires.Load() != 0 {
				t.Fatal("incorrect continuation accounting")
			}
		})
	}
}

func TestRuntimeIngressRejectsForeignAndReleasedLineage(t *testing.T) {
	for name, construct := range bindingConstructors {
		t.Run(name, func(t *testing.T) {
			f := runtimeingresstest.NewFixture()
			construction, scope := runtimeingresstest.Construction(f)
			defer scope.Close()
			state, finish, err := construct(construction, func() error { return nil })
			finish()
			if err != nil {
				t.Fatal(err)
			}
			ctx, graph := f.Context()
			f.Membership = false
			if _, _, err := state.EnterRuntimeIngress(ctx); err == nil {
				t.Fatal("foreign graph accepted")
			}
			f.Membership = true
			graph.Release()
			if _, _, err := state.EnterRuntimeIngress(ctx); err == nil {
				t.Fatal("released graph reopened")
			}
			if _, _, err := state.EnterRuntimeIngress(context.Background()); err == nil {
				t.Fatal("missing graph silently admitted")
			}
			if f.SourceAcquires.Load() != 0 || f.Graphs.Load() != 0 || f.Resources.Load() != 0 {
				t.Fatal("fallback admission or failed-acquire leak")
			}
		})
	}
}

func TestRuntimeIngressPreparationErrorIsStickyAndJoined(t *testing.T) {
	for name, construct := range bindingConstructors {
		t.Run(name, func(t *testing.T) {
			f := runtimeingresstest.NewFixture()
			construction, scope := runtimeingresstest.Construction(f)
			entered, proceed := make(chan struct{}), make(chan struct{})
			closeEntered := make(chan struct{})
			state, finish, err := construct(construction, func() error { close(closeEntered); return nil })
			finish()
			if err != nil {
				t.Fatal(err)
			}
			sentinel := errors.New("private protocol preparation failed")
			result := make(chan error, 1)
			go func() { result <- state.Prepare(func() error { close(entered); <-proceed; return sentinel }) }()
			runtimeingresstest.Wait(t, entered)
			done := make(chan struct{})
			go func() { _ = scope.Close(); close(done) }()
			runtimeingresstest.Pending(t, closeEntered)
			close(proceed)
			if err := <-result; !errors.Is(err, sentinel) {
				t.Fatal(err)
			}
			runtimeingresstest.Wait(t, done)
			if err := state.Prepare(func() error { t.Fatal("closed preparation restarted"); return nil }); err == nil {
				t.Fatal("closed preparation accepted")
			}
		})
	}
}

func TestRuntimeIngressConstructionCloseWaitsForReturn(t *testing.T) {
	for name, construct := range bindingConstructors {
		t.Run(name, func(t *testing.T) {
			f := runtimeingresstest.NewFixture()
			construction, scope := runtimeingresstest.Construction(f)
			entered := make(chan struct{})
			state, finish, err := construct(construction, func() error { close(entered); return nil })
			if err != nil {
				t.Fatal(err)
			}
			_ = state.Close()
			done := make(chan struct{})
			go func() { _ = scope.Close(); close(done) }()
			runtimeingresstest.Pending(t, entered)
			runtimeingresstest.Pending(t, done)
			finish()
			finish()
			runtimeingresstest.Wait(t, entered)
			runtimeingresstest.Wait(t, done)
		})
	}
}

func TestRuntimeIngressCanceledConstructionRegistrationDoesNotSelfWait(t *testing.T) {
	for name, construct := range bindingConstructors {
		t.Run(name, func(t *testing.T) {
			f := runtimeingresstest.NewFixture()
			construction, scope := runtimeingresstest.Construction(f)
			if err := scope.Close(); err != nil {
				t.Fatal(err)
			}
			entered := make(chan struct{})
			state, finish, err := construct(construction, func() error { close(entered); return nil })
			if err == nil {
				t.Fatal("canceled construction accepted")
			}
			if state == nil {
				t.Fatal("immediate registration lost its cleanup observer")
			}
			runtimeingresstest.Pending(t, entered)
			finish()
			runtimeingresstest.Wait(t, entered)
			if err := state.callbacks.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRuntimeIngressConstructorPanicReleasesReturnGate(t *testing.T) {
	for name, construct := range bindingConstructors {
		t.Run(name, func(t *testing.T) {
			f := runtimeingresstest.NewFixture()
			construction, scope := runtimeingresstest.Construction(f)
			entered := make(chan struct{})
			var recovered any
			func() {
				defer func() { recovered = recover() }()
				state, finish, err := construct(construction, func() error { close(entered); return nil })
				if err != nil {
					t.Fatal(err)
				}
				defer finish()
				_ = state.Close()
				runtimeingresstest.Pending(t, entered)
				panic("constructor observer panicked")
			}()
			if recovered == nil {
				t.Fatal("observer panic was swallowed")
			}
			runtimeingresstest.Wait(t, entered)
			if err := scope.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRuntimeTaskCapturesBeforePublicationAndJoins(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	state, finish, err := NewServerBinding(construction, func() error { return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	ctx, graph := f.Context()
	entered, proceed := make(chan struct{}), make(chan struct{})
	if !state.RunTask(ctx, func(owned context.Context) {
		close(entered)
		<-proceed
		lease, _ := adapter.RuntimeLeaseFromContext(owned)
		fork, err := lease.Fork()
		if err != nil {
			t.Error(err)
		} else {
			fork.Release()
		}
	}) {
		t.Fatal("task rejected")
	}
	graph.Release()
	runtimeingresstest.Wait(t, entered)
	done := make(chan struct{})
	go func() { _ = scope.Close(); close(done) }()
	runtimeingresstest.Pending(t, done)
	close(proceed)
	runtimeingresstest.Wait(t, done)
	if f.Graphs.Load() != 0 || f.Resources.Load() != 0 || f.SourceAcquires.Load() != 0 {
		t.Fatal("task ownership did not drain exactly")
	}
}

func TestRuntimeBackgroundWorkerCannotGrantRequestLineage(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	defer scope.Close()
	state, finish, err := NewServerBinding(construction, func() error { return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	invoked := false
	if state.RunTask(context.WithValue(construction, ingressTestContextKey{}, true), func(context.Context) { invoked = true }) {
		t.Fatal("unadmitted request task accepted")
	}
	if invoked || f.SourceAcquires.Load() != 0 {
		t.Fatal("constructor source used as request admission")
	}
	done := make(chan struct{})
	if !state.RunTask(state.Context(), func(ctx context.Context) {
		if _, ok := adapter.RuntimeLeaseFromContext(ctx); ok {
			t.Error("accept worker owns request graph")
		}
		close(done)
	}) {
		t.Fatal("private accept worker rejected")
	}
	runtimeingresstest.Wait(t, done)
}

func TestRuntimeTaskPanicRemainsStickyButActualWorkerJoins(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	state, finish, err := NewServerBinding(construction, func() error { return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	ctx, graph := f.Context()
	if !state.RunTask(ctx, func(context.Context) { panic("task fixture") }) {
		t.Fatal("task rejected")
	}
	graph.Release()
	runtimeingresstest.Wait(t, state.Failed())
	if err := scope.Close(); err == nil {
		t.Fatal("task panic certified clean retirement")
	}
	if err := state.CloseAndWait(); err == nil {
		t.Fatal("uncertainty was not sticky")
	}
	if f.Graphs.Load() == 0 || f.Resources.Load() == 0 {
		t.Fatal("uncertain operation released exact reservations")
	}
}

func TestRuntimeCallbackPanicRetainsOwnershipAndJoinsInvocation(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	state, finish, err := NewServerBinding(construction, func() error { return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	ctx, graph := f.Context()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("callback panic swallowed")
			}
		}()
		_, release, err := state.EnterRuntimeIngress(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		panic("callback fixture")
	}()
	graph.Release()
	if err := scope.Close(); err == nil {
		t.Fatal("callback panic certified clean retirement")
	}
	if f.Graphs.Load() == 0 || f.Resources.Load() == 0 {
		t.Fatal("uncertain callback released exact reservations")
	}
}

func newHandshakeCarrierFixture(t *testing.T) runtimeingresstest.CarrierFixture {
	t.Helper()
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	t.Cleanup(func() { _ = scope.Close() })
	state, finish, err := NewServerBinding(construction, func() error { return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	ctx, graph := f.Context()
	return runtimeingresstest.CarrierFixture{
		Context: ctx,
		Wrap: func(ctx context.Context, conn net.Conn, onClose N.CloseHandlerFunc) (net.Conn, N.CloseHandlerFunc, error) {
			return WrapConnection(ctx, conn, onClose, state)
		},
		Release:    graph.Release,
		Graphs:     &f.Graphs,
		CloseOwner: state.CloseAndWait,
	}
}

func TestRuntimeProtocolHandshakeIsJoinedBeforeCarrierRelease(t *testing.T) {
	runtimeingresstest.CheckHandshakeJoinsBeforeRelease(t, newHandshakeCarrierFixture(t))
}

func TestRuntimeProtocolHandshakePanicRetainsUncertainty(t *testing.T) {
	runtimeingresstest.CheckHandshakePanicRetainsUncertainty(t, newHandshakeCarrierFixture(t))
}

package boxruntime

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestRuntimeCleanupObserverDeadlineSurvivesScopeFilter(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		scope := adapter.NewScope(context.Background(), f.box.logger)
		scope.Add(func() error { return runtimeCleanupResult(cause) })
		err := scope.Close()
		if err == nil || !errors.Is(err, errRuntimeCleanupIncomplete) {
			t.Fatalf("cleanup uncertainty filtered as success: %v", err)
		}
	}
	cause := errors.New("original cleanup failure")
	for _, original := range []error{cause, errors.Join(context.Canceled, cause)} {
		scope := adapter.NewScope(context.Background(), f.box.logger)
		scope.Add(func() error { return runtimeCleanupResult(original) })
		err := scope.Close()
		if !errors.Is(err, errRuntimeCleanupIncomplete) || !errors.Is(err, cause) {
			t.Fatalf("cleanup lost sentinel or original cause: %v", err)
		}
	}
	if runtimeCleanupResult(nil) != nil {
		t.Fatal("confirmed cleanup manufactured uncertainty")
	}
}

func TestConfirmRuntimeCleanupUsesOriginalWorkerResult(t *testing.T) {
	cause := errors.New("synchronous scope cleanup failed")
	for _, workerErr := range []error{nil, errors.New("native retirement failed"), context.DeadlineExceeded} {
		worker := &runtimeCoordinator{shutdownDone: make(chan struct{})}
		box := &Box{runtime: worker}
		timeout := &runtimeCleanupObservationTimeout{worker}
		scope := adapter.NewScope(context.Background(), nil)
		scope.Add(func() error { return errors.Join(cause, timeout) })
		initial := scope.Close()
		if !errors.Is(initial, errRuntimeCleanupIncomplete) || !errors.Is(initial, cause) {
			t.Fatalf("scope lost timeout or sibling error: %v", initial)
		}

		expired, cancel := context.WithCancel(context.Background())
		cancel()
		if got := ConfirmRuntimeCleanup(expired, box, initial); got != initial {
			t.Fatalf("canceled confirmation changed the result: %v", got)
		}

		worker.shutdownError = workerErr
		close(worker.shutdownDone)
		// Both channels are ready, and select picks either one.
		for range 64 {
			if got := ConfirmRuntimeCleanup(expired, box, initial); !errors.Is(got, cause) || errors.Is(got, errRuntimeCleanupIncomplete) != (workerErr != nil) {
				t.Fatalf("finished cleanup stayed unconfirmed past the wait deadline: %v", got)
			}
		}
		if got := ConfirmRuntimeCleanup(context.Background(), &Box{}, initial); got != initial {
			t.Fatalf("different Box used the worker result: %v", got)
		}
		got := ConfirmRuntimeCleanup(context.Background(), box, initial)
		if !errors.Is(got, cause) || errors.Is(got, errRuntimeCleanupIncomplete) != (workerErr != nil) {
			t.Fatalf("confirmation lost a real error or left an obsolete timeout: %v", got)
		}
		if workerErr != nil && !errors.Is(got, workerErr) {
			t.Fatalf("confirmation lost worker cause %v: %v", workerErr, got)
		}
		if !errors.Is(initial, timeout) {
			t.Fatalf("confirmation changed the cached initial Box result: %v", initial)
		}
	}
}

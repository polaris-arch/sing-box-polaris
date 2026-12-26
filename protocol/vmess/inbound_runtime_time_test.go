package vmess

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/internal/runtimeingresstest"
	"github.com/sagernet/sing-box/transport/runtimeingress"
)

func TestRuntimeVMessLegacyClockTailIsFenced(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	closed := make(chan struct{})
	state, finish, err := runtimeingress.NewBinding(construction, func() error { close(closed); return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	entered, proceed, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	clock := wrapTime(state, func() time.Time { calls.Add(1); close(entered); <-proceed; return time.Unix(1, 0) })
	go func() { _ = clock(); close(returned) }()
	runtimeingresstest.Wait(t, entered)
	done := make(chan struct{})
	go func() { _ = scope.Close(); close(done) }()
	runtimeingresstest.Wait(t, closed)
	runtimeingresstest.Pending(t, done)
	close(proceed)
	runtimeingresstest.Wait(t, returned)
	runtimeingresstest.Wait(t, done)
	_ = clock()
	if calls.Load() != 1 {
		t.Fatal("late private ticker callback reached retired clock provider")
	}
}

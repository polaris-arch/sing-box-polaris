package transport

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/runtimegraph"
)

func TestSharedPoolCanceledWaiterRetainsCreationAndLateClose(t *testing.T) {
	watchdog, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	owner, err := runtimegraph.NewResourceOwner(context.Background(), adapter.RuntimeResourceID{Incarnation: "shared-pool", Sequence: 1}, nil, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	parent, err := owner.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Release()
	ctx, cancel := context.WithCancel(adapter.ContextWithRuntimeResourceLease(watchdog, parent))
	defer cancel()
	entered, releaseDial, closeEntered, releaseClose := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var dialOnce, closeOnce sync.Once
	unblockDial := func() { dialOnce.Do(func() { close(releaseDial) }) }
	defer unblockDial()
	unblockClose := func() { closeOnce.Do(func() { close(releaseClose) }) }
	defer unblockClose()
	pool := NewConnPool(ConnPoolOptions[int]{Mode: ConnPoolSingle, IsAlive: func(int) bool { return true }, Close: func(int, error) { close(closeEntered); <-releaseClose }})
	returned := make(chan error, 1)
	go func() {
		_, _, _, err := pool.AcquireShared(ctx, func(owned context.Context) (int, error) {
			if _, ok := adapter.RuntimeResourceLeaseFromContext(owned, owner.ID()); !ok {
				panic("lost creation continuation")
			}
			close(entered)
			<-releaseDial
			return 1, nil
		})
		returned <- err
	}()
	select {
	case <-entered:
	case <-watchdog.Done():
		t.Fatal(watchdog.Err())
	}
	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-watchdog.Done():
		t.Fatal(watchdog.Err())
	}
	parent.Release()
	owner.Seal()
	select {
	case <-owner.Closed():
		t.Fatal("canceled waiter freed live creation")
	default:
	}
	unblockDial()
	select {
	case <-closeEntered:
	case <-watchdog.Done():
		t.Fatal(watchdog.Err())
	}
	select {
	case <-owner.Closed():
		t.Fatal("late physical close freed before completion")
	default:
	}
	unblockClose()
	if err := owner.WaitClosed(watchdog); err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedPoolSelectionChangeDetachesPendingDial(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	oldDialEntered, releaseOldDial, oldClosed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	pool := NewConnPool(ConnPoolOptions[int]{
		Mode: ConnPoolSingle, IsAlive: func(int) bool { return true },
		Close: func(conn int, _ error) {
			if conn == 1 {
				close(oldClosed)
			}
		},
	})
	defer pool.Close()
	release := sync.OnceFunc(func() { close(releaseOldDial) })
	defer release()
	var published atomic.Int32
	published.Store(1)
	var previous int32
	pool.sharedSelectionChanged = func() bool {
		current := published.Load()
		changed := current != previous
		previous = current
		return changed
	}
	dial := func(context.Context) (int, error) {
		member := int(published.Load())
		if member == 1 {
			close(oldDialEntered)
			<-releaseOldDial
		}
		return member, nil
	}
	oldResult := make(chan int, 1)
	go func() {
		conn, _, _, err := pool.AcquireShared(ctx, dial)
		if err == nil {
			pool.Release(conn, true)
		}
		oldResult <- conn
	}()
	runtimeTransportAwait(t, oldDialEntered)
	published.Store(2)
	current, _, created, err := pool.AcquireShared(ctx, dial)
	if current != 2 || !created || err != nil {
		t.Fatalf("new selection waited for the old dial: conn %d, created %t, %v", current, created, err)
	}
	pool.Release(current, true)
	release()
	runtimeTransportAwait(t, oldClosed)
	select {
	case conn := <-oldResult:
		if conn != current {
			t.Fatalf("late completion published connection %d, want %d", conn, current)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

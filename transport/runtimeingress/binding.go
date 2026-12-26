package runtimeingress

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

// Binding keeps an inbound's callbacks attached to the graph that admitted them.
// Server bindings also join background tasks and retain ownership on panic.
// Physical carriers and each callback hold independent exact continuations.
type Binding struct {
	ctx             context.Context
	source          adapter.RuntimeResourceSource
	callbacks       *outbound.RuntimeIOFence
	startOnce       sync.Once
	startErr        error
	taskMu          sync.Mutex
	taskErr         error
	failed          chan struct{}
	failOnce        sync.Once
	prepareReturned bool
	prepareEntered  bool
}

type constructionPending struct{}

func (*constructionPending) Error() string {
	return "runtime inbound cleanup is waiting for constructor return"
}
func (*constructionPending) RuntimeCleanupIncomplete() bool { return true }

// NewBinding registers cleanup before construction can start. The caller must
// defer finish immediately, including on errors. Outside preparation it is a no-op.
func NewBinding(ctx context.Context, closeProtocol func() error) (*Binding, func(), error) {
	return newBinding(ctx, closeProtocol, false)
}

// NewServerBinding also tracks workers that can outlive individual callbacks.
func NewServerBinding(ctx context.Context, closeProtocol func() error) (*Binding, func(), error) {
	return newBinding(ctx, closeProtocol, true)
}

func newBinding(ctx context.Context, closeProtocol func() error, trackTasks bool) (*Binding, func(), error) {
	if !adapter.IsRuntimePreparation(ctx) {
		return nil, func() {}, nil
	}
	source, ok := adapter.RuntimeResourceSourceFromContext(ctx)
	if !ok || !adapter.HasConstructionScope(ctx) {
		return nil, func() {}, errors.New("runtime inbound requires its constructor resource and cleanup scope")
	}
	r := &Binding{ctx: ctx, source: source}
	if trackTasks {
		r.failed = make(chan struct{})
	}
	done := make(chan struct{})
	finish := sync.OnceFunc(func() { close(done) })
	returned := false
	defer func() {
		if !returned {
			finish()
		}
	}()
	r.callbacks = outbound.NewRuntimeIOFence(func() error {
		<-done
		// Join a partial Start and prevent a late Start after rollback.
		r.startOnce.Do(func() { r.startErr = errors.New("runtime inbound closed before preparation") })
		if trackTasks && r.prepareEntered && !r.prepareReturned {
			r.RecordFailure(errors.New("preparation unwound without returning"))
		}
		return closeProtocol()
	})
	// A canceled scope may call cleanup synchronously from registration. It
	// cannot wait for this same constructor to return on the current stack.
	var registering atomic.Bool
	registering.Store(true)
	err := adapter.DeferConstructionCleanup(ctx, func() error {
		if registering.Load() {
			_ = r.Close()
			return &constructionPending{}
		}
		return r.CloseAndWait()
	})
	registering.Store(false)
	result := r
	if err == nil {
		if err = adapter.ConstructionScopeErr(ctx); err != nil {
			result = nil
		}
	}
	returned = true
	return result, finish, err
}

func (r *Binding) Context() context.Context { return r.ctx }
func (r *Binding) Failed() <-chan struct{}  { return r.failed }
func (r *Binding) Acquire() (func(), error) { return r.callbacks.Acquire() }
func (r *Binding) Close() error             { return r.callbacks.Close() }

func (r *Binding) WrapLogger(base logger.ContextLogger) logger.ContextLogger {
	if r == nil {
		return base
	}
	return outbound.WrapRuntimeLogger(base, r.callbacks)
}

// EnterRuntimeIngress must be paired with a directly deferred release. Server
// callbacks retain uncertain ownership if they panic during the handoff.
func (r *Binding) EnterRuntimeIngress(ctx context.Context) (context.Context, func(), error) {
	if r == nil {
		return ctx, func() {}, nil
	}
	leave, err := r.callbacks.Acquire()
	if err != nil {
		return nil, nil, err
	}
	// A stale incoming handle never falls back to the currently active graph or
	// root receiver source. Detours must be present in the admitted graph too.
	owned, release, err := adapter.AcquireRuntimeOperation(ctx, nil)
	if err != nil {
		leave()
		return nil, nil, err
	}
	graph, ok := adapter.RuntimeLeaseFromContext(owned)
	if !ok {
		release()
		leave()
		return nil, nil, errors.New("runtime inbound callback has no admitted graph")
	}
	resource, err := graph.RetainResource(r.source.ID())
	if err != nil {
		release()
		leave()
		return nil, nil, err
	}
	owned = adapter.ContextWithRuntimeResourceLease(owned, resource)
	var once sync.Once
	if r.failed == nil {
		return owned, func() { once.Do(func() { resource.Release(); release(); leave() }) }, nil
	}
	return owned, func() {
		failure := recover()
		once.Do(func() {
			if failure != nil {
				r.RecordFailure(fmt.Errorf("inbound callback panic: %v", failure))
				leave()
				return
			}
			resource.Release()
			release()
			leave()
		})
		if failure != nil {
			panic(failure)
		}
	}, nil
}

func (r *Binding) Prepare(start func() error) error {
	if r == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	leave, err := r.callbacks.Acquire()
	if err != nil {
		return err
	}
	defer leave()
	r.startOnce.Do(func() {
		r.startErr = errors.New("runtime inbound preparation did not return")
		r.prepareEntered = true
		r.startErr = start()
		r.prepareReturned = true
	})
	return r.startErr
}

func (r *Binding) RecordFailure(err error) {
	if err == nil {
		return
	}
	if r.failed != nil {
		r.failOnce.Do(func() { close(r.failed) })
	}
	r.taskMu.Lock()
	r.taskErr = errors.Join(r.taskErr, fmt.Errorf("ingress lifetime incomplete: %v", err))
	r.taskMu.Unlock()
	_ = r.callbacks.Close()
}

func (r *Binding) CloseAndWait() error {
	err := r.callbacks.RuntimeCloseAndWait()
	if r.failed == nil {
		return err
	}
	r.taskMu.Lock()
	defer r.taskMu.Unlock()
	return errors.Join(err, r.taskErr)
}

// Background acceptance owns only a callback slot, never request admission.
// Session tasks retain exact inherited operations before any goroutine exists.
func (r *Binding) RunTask(ctx context.Context, task func(context.Context)) bool {
	if r.failed == nil {
		return false
	}
	leave, err := r.callbacks.Acquire()
	if err != nil {
		return false
	}
	owned := ctx
	release := func() {}
	if ctx != r.ctx {
		owned, release, err = r.retain(ctx)
		if err != nil {
			leave()
			return false
		}
	}
	go func() {
		returned := false
		defer leave()
		defer func() {
			value := recover()
			if value != nil || !returned {
				r.RecordFailure(fmt.Errorf("server task did not complete (panic=%v)", value))
				// Retain the exact operation on uncertainty, while joining the real task.
				_ = r.callbacks.Close()
				return
			}
			release()
		}()
		task(owned)
		returned = true
	}()
	return true
}

func (r *Binding) retain(ctx context.Context) (context.Context, func(), error) {
	owned, release, err := adapter.AcquireRuntimeOperation(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	graph, ok := adapter.RuntimeLeaseFromContext(owned)
	if !ok {
		release()
		return nil, nil, errors.New("session task lacks admitted graph")
	}
	resource, err := graph.RetainResource(r.source.ID())
	if err != nil {
		release()
		return nil, nil, err
	}
	owned = adapter.ContextWithRuntimeResourceLease(owned, resource)
	var once sync.Once
	return owned, func() { once.Do(func() { resource.Release(); release() }) }, nil
}

type inboundClock struct {
	clock   func() time.Time
	runtime *Binding
}

func (c inboundClock) TimeFunc() func() time.Time {
	return func() (now time.Time) {
		leave, err := c.runtime.callbacks.Acquire()
		if err != nil {
			return time.Now()
		}
		defer leave()
		defer func() {
			if value := recover(); value != nil {
				c.runtime.RecordFailure(fmt.Errorf("clock callback panic: %v", value))
				now = time.Now()
			}
		}()
		return c.clock()
	}
}

func (r *Binding) BindContext(ctx context.Context) context.Context {
	clock := ntp.TimeFuncFromContext(ctx)
	if clock != nil {
		ctx = service.ContextWith[ntp.TimeService](service.ExtendContext(ctx), inboundClock{clock, r})
	}
	r.ctx = ctx
	return ctx
}

func CloneOptions[T any](ctx context.Context, options T) (T, error) {
	if !adapter.IsRuntimePreparation(ctx) {
		return options, nil
	}
	data, err := json.MarshalContext(ctx, options)
	if err != nil {
		return options, err
	}
	var cloned T
	err = json.UnmarshalContext(ctx, data, &cloned)
	return cloned, err
}

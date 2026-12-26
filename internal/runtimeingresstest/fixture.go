package runtimeingresstest

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
)

// Pure ownership fixtures. Constructors and preparation must never bind sockets,
// acquire the published graph, or start receiving protocol traffic.
type Fixture struct {
	id             adapter.RuntimeResourceID
	Graphs         atomic.Int64
	Resources      atomic.Int64
	SourceAcquires atomic.Int64
	GraphAcquires  atomic.Int64
	Membership     bool
}
type ingressSource struct{ owner *Fixture }

func (s ingressSource) ID() adapter.RuntimeResourceID { return s.owner.id }
func (s ingressSource) Acquire() (adapter.RuntimeResourceLease, error) {
	s.owner.SourceAcquires.Add(1)
	return nil, errors.New("root source admission must not be used")
}

func (f *Fixture) Acquire() (adapter.RuntimeLease, error) {
	f.GraphAcquires.Add(1)
	return nil, errors.New("constructor activated graph admission")
}

type Graph struct {
	adapter.RuntimeLease
	owner    *Fixture
	mu       sync.Mutex
	released bool
}

func (g *Graph) Fork() (adapter.RuntimeLease, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.released {
		return nil, net.ErrClosed
	}
	g.owner.Graphs.Add(1)
	return &Graph{owner: g.owner}, nil
}

func (g *Graph) RetainResource(id adapter.RuntimeResourceID) (adapter.RuntimeResourceLease, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.released || !g.owner.Membership || id != g.owner.id {
		return nil, net.ErrClosed
	}
	g.owner.Resources.Add(1)
	return &ingressResource{owner: g.owner}, nil
}

func (g *Graph) Release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.released {
		g.released = true
		g.owner.Graphs.Add(-1)
	}
}

type ingressResource struct {
	owner    *Fixture
	mu       sync.Mutex
	released bool
}

func (r *ingressResource) ID() adapter.RuntimeResourceID { return r.owner.id }
func (*ingressResource) Retiring() <-chan struct{}       { return nil }
func (r *ingressResource) Fork() (adapter.RuntimeResourceLease, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return nil, net.ErrClosed
	}
	r.owner.Resources.Add(1)
	return &ingressResource{owner: r.owner}, nil
}

func (r *ingressResource) Release() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.released {
		r.released = true
		r.owner.Resources.Add(-1)
	}
}

func NewFixture() *Fixture {
	return &Fixture{id: adapter.RuntimeResourceID{Incarnation: "ingress", Sequence: 1}, Membership: true}
}

func (f *Fixture) Context() (context.Context, *Graph) {
	f.Graphs.Add(1)
	graph := &Graph{owner: f}
	return adapter.ContextWithRuntimeLease(context.Background(), graph), graph
}

func Construction(f *Fixture) (context.Context, *adapter.Scope) {
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	ctx := adapter.ContextWithConstructionScope(scope.Context(), scope)
	ctx = adapter.ContextWithRuntimePreparation(ctx)
	ctx = adapter.ContextWithRuntimeResourceSource(ctx, ingressSource{f})
	ctx = listener.ContextWithRuntimeBinding(ctx, listener.RuntimeBinding{Admission: f})
	return ctx, scope
}

func Wait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("ownership barrier watchdog")
	}
}

func Pending(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
		t.Fatal("cleanup completed before the admitted callback")
	default:
	}
}

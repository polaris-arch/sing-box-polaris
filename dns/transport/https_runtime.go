package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type runtimeHTTPSDetourKey struct{}
type runtimeHTTPSSelectionKey struct{}

// ContextWithRuntimeHTTPSDetour opts a router-owned HTTPS transport into an
// admitted-view selector detour. Other transport consumers keep captured edges.
func ContextWithRuntimeHTTPSDetour(ctx context.Context, admission adapter.RuntimeAdmission) context.Context {
	return context.WithValue(ctx, runtimeHTTPSDetourKey{}, admission)
}

type runtimeHTTPSSelection struct {
	outbound adapter.Outbound
	id       adapter.RuntimeResourceID
}

type runtimeHTTPSDetour struct{}

func (runtimeHTTPSDetour) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	selection, selected := ctx.Value(runtimeHTTPSSelectionKey{}).(runtimeHTTPSSelection)
	graph, admitted := adapter.RuntimeLeaseFromContext(ctx)
	if !selected || !admitted {
		return nil, errors.New("HTTPS detour requires an admitted selector")
	}
	lease, err := graph.RetainResource(selection.id)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	ctx, err = outbound.ContextForRuntimeOwnedSessionID(adapter.ContextWithRuntimeResourceLease(ctx, lease), selection.id)
	if err != nil {
		return nil, err
	}
	return selection.outbound.DialContext(ctx, network, destination)
}

func (runtimeHTTPSDetour) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("HTTPS detour only supports TCP")
}

// A pooled carrier owns the exact physical receiver, not a whole graph or its
// selector's changing membership. The HTTP fences must join before release.
type runtimeHTTPSPool struct {
	*HTTPSTransportWrapper
	leaf      adapter.RuntimeResourceLease
	revision  uint64
	users     int
	retired   bool
	closeOnce sync.Once
	closed    chan struct{}
}

func (t *HTTPSTransport) exchangeRuntimeHTTPS(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	graph, _ := adapter.RuntimeLeaseFromContext(ctx)
	view := graph.View()
	if current, _ := view.DNSTransportManager().Transport(t.Tag()); current != t {
		return nil, errors.New("HTTPS detour is outside its admitted view")
	}
	outbounds, ok := view.(adapter.RuntimeOutboundView)
	if !ok {
		return nil, errors.New("HTTPS detour cannot retain its selected outbound")
	}
	current, _ := view.OutboundManager().Outbound(t.runtimeDetour)
	selector, ok := current.(adapter.OutboundGroup)
	if !ok {
		return nil, errors.New("HTTPS detour selector is unavailable")
	}
	if probe, ok := selector.(interface{ EphemeralPoolProbe() bool }); ok && probe.EphemeralPoolProbe() {
		// The existing probe operation pins its selector explicitly and
		// rejects a stale selection at dial time. It never shares a carrier.
		id, ok := outbounds.RuntimeOutboundResource(selector)
		if !ok {
			return nil, errors.New("HTTPS probe selector has no admitted resource")
		}
		ctx = context.WithValue(ctx, runtimeHTTPSSelectionKey{}, runtimeHTTPSSelection{selector, id})
		return t.exchangeProbe(ctx, message)
	}

	// Sample selection in the same critical section used to assign a pool.
	// Later queries in the same graph can see an in-place selection change.
	t.transportAccess.Lock()
	if t.closed {
		t.transportAccess.Unlock()
		return nil, net.ErrClosed
	}
	if err := t.closeErr; err != nil {
		t.transportAccess.Unlock()
		return nil, err
	}
	selected := selector.Selected(N.NetworkTCP)
	leafID, ok := outbounds.RuntimeOutboundResource(selected)
	if !ok {
		t.transportAccess.Unlock()
		return nil, errors.New("HTTPS detour selection has no admitted resource")
	}
	revision := view.Identity().Revision
	if _, nested := selected.(adapter.OutboundGroup); nested || len(selected.Dependencies()) != 0 {
		// This selection can change egress beneath the direct member. Keep
		// the selector's dial behavior but cannot just key a shared pool by
		// the unchanged resource ID of that member.
		if pool := t.runtimePool; pool != nil && revision >= pool.revision {
			t.retireRuntimeHTTPSPoolLocked(pool)
		}
		t.transportAccess.Unlock()
		id, ok := outbounds.RuntimeOutboundResource(selector)
		if !ok {
			return nil, errors.New("HTTPS selector has no admitted resource")
		}
		ctx = context.WithValue(ctx, runtimeHTTPSSelectionKey{}, runtimeHTTPSSelection{selector, id})
		return t.exchangeProbe(ctx, message)
	}
	// Business DNS takes the same physical path as the admitted selector.
	// Its already-issued exchanges drain with their pool when selection changes.
	ctx = context.WithValue(ctx, runtimeHTTPSSelectionKey{}, runtimeHTTPSSelection{selected, leafID})
	if urltest.IsLegacyPoolProbeDNS(ctx, t.Tag()) {
		t.transportAccess.Unlock()
		return t.exchangeProbe(ctx, message)
	}
	pool := t.runtimePool
	if pool != nil && pool.leaf.ID() != leafID {
		if revision < pool.revision {
			// A query admitted to an older graph may still dial its old
			// path, but should not displace the pool serving the new path.
			t.transportAccess.Unlock()
			return t.exchangeProbe(ctx, message)
		}
		t.retireRuntimeHTTPSPoolLocked(pool)
		pool = nil
	}
	if pool == nil {
		leaf, err := graph.RetainResource(leafID)
		if err != nil {
			t.transportAccess.Unlock()
			return nil, err
		}
		select {
		case <-leaf.Retiring():
			leaf.Release()
			t.transportAccess.Unlock()
			return t.exchangeProbe(ctx, message)
		default:
		}
		pool = &runtimeHTTPSPool{
			HTTPSTransportWrapper: NewHTTPSTransportWrapper(t.dialer, t.serverAddr, new(atomic.Bool)),
			leaf:                  leaf,
			revision:              revision,
			closed:                make(chan struct{}),
		}
		t.runtimePool = pool
		if t.runtimePools == nil {
			t.runtimePools = make(map[*runtimeHTTPSPool]struct{})
		}
		t.runtimePools[pool] = struct{}{}
		go t.watchRuntimeHTTPSPool(pool)
	}
	pool.revision = max(pool.revision, revision)
	pool.users++
	t.transportAccess.Unlock()

	response, err := t.exchange(ctx, message, pool.HTTPSTransportWrapper)
	if !t.keepIdle.Load() {
		pool.CloseIdleConnections()
	}
	t.transportAccess.Lock()
	pool.users--
	if errors.Is(err, context.DeadlineExceeded) || pool.retired {
		t.retireRuntimeHTTPSPoolLocked(pool)
	}
	t.transportAccess.Unlock()
	return response, err
}

func (t *HTTPSTransport) watchRuntimeHTTPSPool(pool *runtimeHTTPSPool) {
	select {
	case <-pool.leaf.Retiring():
		t.transportAccess.Lock()
		t.retireRuntimeHTTPSPoolLocked(pool)
		t.transportAccess.Unlock()
	case <-pool.closed:
	}
}

func (t *HTTPSTransport) retireRuntimeHTTPSPoolLocked(pool *runtimeHTTPSPool) {
	if t.runtimePool == pool {
		t.runtimePool = nil
	}
	pool.retired = true
	if pool.users == 0 {
		go t.closeRuntimeHTTPSPool(pool)
	}
}

func (t *HTTPSTransport) closeRuntimeHTTPSPool(pool *runtimeHTTPSPool) {
	pool.closeOnce.Do(func() {
		defer close(pool.closed)
		if err := pool.RuntimeCloseAndWait(); err != nil {
			// Unconfirmed cleanup cannot release a potentially live carrier's
			// dependency. Report it through the transport's normal stop result.
			t.recordClose(err)
			return
		}
		pool.leaf.Release()
		t.transportAccess.Lock()
		delete(t.runtimePools, pool)
		t.transportAccess.Unlock()
	})
}

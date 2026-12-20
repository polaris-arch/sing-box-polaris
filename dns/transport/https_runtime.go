package transport

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mdns "github.com/miekg/dns"
)

type (
	runtimeHTTPSDetourKey    struct{}
	runtimeHTTPSSelectionKey struct{}
)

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

// The late-bound pool owns its selected outbound lease. For captured pools the
// transport already holds the selector dependency for its entire lifetime.
type runtimeHTTPSPool struct {
	*HTTPSTransportWrapper
	selection runtimeHTTPSSelection
	path      []group.SelectionStep
	egress    adapter.RuntimeResourceLease
	revision  uint64
	users     int
	retired   bool
	closeOnce sync.Once
	closed    chan struct{}
}

func (t *HTTPSTransport) exchangeCapturedHTTPS(ctx context.Context, message *mdns.Msg) (*mdns.Msg, error) {
	t.transportAccess.Lock()
	if t.closed {
		t.transportAccess.Unlock()
		return nil, net.ErrClosed
	}
	path := group.SelectionPath(t.capturedGroup, N.NetworkTCP)
	if len(path) < 2 {
		t.transportAccess.Unlock()
		return nil, errors.New("captured HTTPS detour has no selected leaf")
	}
	pool := t.runtimePool
	if pool != nil && pool.path == nil {
		pool.path = path
	}
	if pool == nil || !slices.Equal(pool.path, path) {
		if pool != nil {
			t.retireRuntimeHTTPSPoolLocked(pool)
		}
		pool = &runtimeHTTPSPool{
			HTTPSTransportWrapper: NewHTTPSTransportWrapper(t.dialer, t.serverAddr, t.fallback),
			path:                  path,
			closed:                make(chan struct{}),
		}
		t.setRuntimeHTTPSPoolLocked(pool)
	}
	pool.users++
	t.transportAccess.Unlock()
	return t.exchangeHTTPSPool(ctx, message, pool)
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
		return t.exchangeDedicated(ctx, message, urltest.ErrProbeNotRun)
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
	path := group.SelectionPath(selector, N.NetworkTCP)
	if len(path) < 2 {
		t.transportAccess.Unlock()
		return nil, errors.New("HTTPS detour selector has no selection")
	}
	// The outer selector is bypassed. Replacing its unselected members must
	// not retire the pool if the path below it is unchanged.
	path = path[1:]
	egress := path[0].Outbound
	id, ok := outbounds.RuntimeOutboundResource(egress)
	if !ok {
		t.transportAccess.Unlock()
		return nil, errors.New("HTTPS detour selection has no admitted resource")
	}
	// Bypass only the outer selector's interrupt registration. The
	// selected outbound still handles its own detours and selection changes.
	selection := runtimeHTTPSSelection{egress, id}
	ctx = context.WithValue(ctx, runtimeHTTPSSelectionKey{}, selection)
	if urltest.IsLegacyPoolProbeDNS(ctx, t.Tag()) {
		t.transportAccess.Unlock()
		return t.exchangeDedicated(ctx, message, urltest.ErrProbeNotRun)
	}
	revision := view.Identity().Revision
	var pool *runtimeHTTPSPool
	var waitedForClose bool
	for {
		pool = t.runtimePool
		// Several outbound instances can share one resource cohort.
		if pool != nil && pool.selection == selection && slices.Equal(pool.path, path) {
			break
		}
		if pool != nil {
			if revision < pool.revision || waitedForClose {
				// An older admission may still use its own path, but
				// must not displace the pool serving the new path.
				t.transportAccess.Unlock()
				return t.exchangeDedicated(ctx, message, net.ErrClosed)
			}
			t.retireRuntimeHTTPSPoolLocked(pool)
		}
		var pending <-chan struct{}
		for draining := range t.runtimePools {
			if draining.selection == selection && slices.Equal(draining.path, path) && draining.retired && draining.users == 0 {
				pending = draining.closed
				break
			}
		}
		if pending != nil {
			// Do not allocate behind an unresolved close for this same
			// egress. Keep the request's already-admitted path while it waits.
			t.transportAccess.Unlock()
			select {
			case <-pending:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			waitedForClose = true
			t.transportAccess.Lock()
			if t.closed {
				t.transportAccess.Unlock()
				return nil, net.ErrClosed
			}
			if err := t.closeErr; err != nil {
				t.transportAccess.Unlock()
				return nil, err
			}
			continue
		}
		lease, err := graph.RetainResource(id)
		if err != nil {
			t.transportAccess.Unlock()
			return nil, err
		}
		select {
		case <-lease.Retiring():
			lease.Release()
			t.transportAccess.Unlock()
			return t.exchangeDedicated(ctx, message, net.ErrClosed)
		default:
		}
		pool = &runtimeHTTPSPool{
			HTTPSTransportWrapper: NewHTTPSTransportWrapper(t.dialer, t.serverAddr, new(atomic.Bool)),
			selection:             selection,
			path:                  path,
			egress:                lease,
			revision:              revision,
			closed:                make(chan struct{}),
		}
		t.setRuntimeHTTPSPoolLocked(pool)
		go t.watchRuntimeHTTPSPool(pool)
		break
	}
	pool.revision = max(pool.revision, revision)
	pool.users++
	t.transportAccess.Unlock()
	return t.exchangeHTTPSPool(ctx, message, pool)
}

func (t *HTTPSTransport) setRuntimeHTTPSPoolLocked(pool *runtimeHTTPSPool) {
	t.runtimePool = pool
	if t.runtimePools == nil {
		t.runtimePools = make(map[*runtimeHTTPSPool]struct{})
	}
	t.runtimePools[pool] = struct{}{}
}

func (t *HTTPSTransport) exchangeHTTPSPool(ctx context.Context, message *mdns.Msg, pool *runtimeHTTPSPool) (*mdns.Msg, error) {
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
	case <-pool.egress.Retiring():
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
		if pool.egress != nil {
			pool.egress.Release()
		}
		t.transportAccess.Lock()
		delete(t.runtimePools, pool)
		t.transportAccess.Unlock()
	})
}

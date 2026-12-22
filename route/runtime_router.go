package route

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	outbound "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// RuntimeRouter is stable ingress, never a graph leaf. Structural bindings are
// supplied by the Box's stable-resource adapter; graph constructors use leaves.
type RuntimeRouter struct {
	admission  adapter.RuntimeAdmission
	dns        *RuntimeDNSRouter
	structural runtimeRouterStructure
}

type RuntimeRouterStructure struct {
	RuleSets      map[string]adapter.RuleSet
	FindProcess   bool
	FindNeighbor  bool
	Neighbor      adapter.NeighborResolver
	NeighborView  func() adapter.NeighborResolver
	AppendTracker func(adapter.ConnectionTracker)
	ResetNetwork  func()
}
type runtimeRouterStructure = RuntimeRouterStructure

func NewRuntimeRouter(admission adapter.RuntimeAdmission, structure RuntimeRouterStructure) *RuntimeRouter {
	rules := make(map[string]adapter.RuleSet, len(structure.RuleSets))
	maps.Copy(rules, structure.RuleSets)
	structure.RuleSets = rules
	return &RuntimeRouter{admission: admission, dns: NewRuntimeDNSRouter(admission), structural: structure}
}

// BindInitialStructure is called once before inbound constructors or admissions.
func (r *RuntimeRouter) BindInitialStructure(structure RuntimeRouterStructure) {
	r.structural = structure
}

func (*RuntimeRouter) Start(adapter.StartStage, *adapter.Scope) error { return nil }

// AcquireHostPort binds a fresh endpoint callback or a continued flow to the
// same graph as its real endpoint allocation. The caller owns the returned lease.
func (r *RuntimeRouter) AcquireHostPort(ctx context.Context) (tun.RoutedPort, adapter.RuntimeLease, error) {
	source, ok := adapter.RuntimeResourceSourceFromContext(ctx)
	if !ok {
		return nil, nil, errors.New("runtime host flow has no endpoint source")
	}
	lease, err := r.admit(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	endpoint, err := lease.RetainResource(source.ID())
	if err != nil {
		lease.Release()
		return nil, nil, err
	}
	endpoint.Release()
	view, ok := lease.View().(interface {
		HostPortFor(adapter.RuntimeResourceID) tun.RoutedPort
	})
	if !ok {
		lease.Release()
		return nil, nil, errors.New("runtime view has no host port inventory")
	}
	return view.HostPortFor(source.ID()), lease, nil
}

func (r *RuntimeRouter) admit(ctx context.Context, routeFlow bool) (adapter.RuntimeLease, error) {
	if previous, ok := adapter.RuntimeLeaseFromContext(ctx); ok {
		if verdict, ok := previous.(*runtimeMappingLease); routeFlow && ok && adapter.IsRuntimeFlowLease(ctx) {
			lease, err := verdict.Fork()
			if err != nil {
				return nil, err
			}
			// Only the first socket can narrow the dispatcher's verdict.
			// A later socket is a new flow, even if the dispatcher still
			// has an accept verdict for its tuple.
			if verdict.claimRoute() {
				return lease, nil
			}
			lease.Release()
		} else {
			lease, err := adapter.ForkRuntimeView(previous)
			if err != nil {
				return nil, err
			}
			return withRuntimeMappings(lease), nil
		}
	}
	lease, err := r.admission.Acquire()
	if err != nil {
		return nil, err
	}
	return withRuntimeMappings(lease), nil
}

func (r *RuntimeRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	lease, err := r.admit(ctx, true)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	invocation, forkErr := lease.Fork()
	if forkErr != nil {
		lease.Release()
		N.CloseOnHandshakeFailure(conn, onClose, forkErr)
		return
	}
	var invocationOnce, flowOnce sync.Once
	releaseInvocation := func() { invocationOnce.Do(invocation.Release) }
	releaseFlow := func() { flowOnce.Do(lease.Release) }
	defer releaseInvocation()
	ctx = adapter.ContextWithRuntimeCarrierHandoff(ctx, func() { releaseFlow(); releaseInvocation() })
	var once sync.Once
	finish := func(err error) {
		once.Do(func() {
			defer releaseFlow()
			if onClose != nil {
				onClose(err)
			}
		})
	}
	ctx = outbound.ContextWithRuntimeInboundClose(ctx, conn)
	owned := &runtimeConn{Conn: conn, lease: lease, finish: finish}
	lease.View().Router().RouteConnectionEx(adapter.ContextWithRuntimeLease(ctx, lease), owned, metadata, finish)
}

func (r *RuntimeRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	lease, err := r.admit(ctx, true)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	invocation, forkErr := lease.Fork()
	if forkErr != nil {
		lease.Release()
		N.CloseOnHandshakeFailure(conn, onClose, forkErr)
		return
	}
	var invocationOnce, flowOnce sync.Once
	releaseInvocation := func() { invocationOnce.Do(invocation.Release) }
	releaseFlow := func() { flowOnce.Do(lease.Release) }
	defer releaseInvocation()
	ctx = adapter.ContextWithRuntimeCarrierHandoff(ctx, func() { releaseFlow(); releaseInvocation() })
	var once sync.Once
	finish := func(err error) {
		once.Do(func() {
			defer releaseFlow()
			if onClose != nil {
				onClose(err)
			}
		})
	}
	owned := &runtimePacketConn{PacketConn: conn, lease: lease, finish: finish}
	lease.View().Router().RoutePacketConnectionEx(adapter.ContextWithRuntimeLease(ctx, lease), owned, metadata, finish)
}

func (r *RuntimeRouter) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	lease, err := r.admit(ctx, true)
	if err != nil {
		return err
	}
	defer lease.Release()
	return lease.View().Router().RouteConnection(adapter.ContextWithRuntimeLease(ctx, lease), conn, metadata)
}

func (r *RuntimeRouter) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	lease, err := r.admit(ctx, true)
	if err != nil {
		return err
	}
	defer lease.Release()
	return lease.View().Router().RoutePacketConnection(adapter.ContextWithRuntimeLease(ctx, lease), conn, metadata)
}

func (r *RuntimeRouter) PreMatch(metadata adapter.InboundContext, firstPacket []byte) adapter.PreMatchResult {
	var lease adapter.RuntimeLease
	var changed <-chan struct{}
	var err error
	if store, ok := r.admission.(interface {
		AcquireWithChanges() (adapter.RuntimeLease, <-chan struct{}, error)
	}); ok && metadata.Network == N.NetworkUDP {
		lease, changed, err = store.AcquireWithChanges()
	} else {
		lease, err = r.admission.Acquire()
	}
	if err != nil {
		return adapter.PreMatchResult{Action: adapter.PreMatchDrop}
	}
	lease = withRuntimeMappings(lease)
	// The concrete leaf receives a bound continuation before metadata resolution
	// or any outbound Port method. No second current-graph admission occurs.
	leaf, ok := lease.View().Router().(interface {
		PreMatchContext(context.Context, adapter.InboundContext, []byte) adapter.PreMatchResult
	})
	if !ok {
		lease.Release()
		return adapter.PreMatchResult{Action: adapter.PreMatchDrop}
	}
	result := leaf.PreMatchContext(adapter.ContextWithRuntimeLease(context.Background(), lease), metadata, firstPacket)
	result.Ownership = lease
	result.ViewChanged = changed
	return result
}

func (r *RuntimeRouter) HijackDNSPacket(ctx context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	lease, err := r.admit(ctx, false)
	if err != nil {
		return
	}
	defer lease.Release()
	// A direct TUN verdict carries the writer's lease on a fresh context.
	// As with other carriers, admit DNS policy at query time.
	if _, ok := adapter.RuntimeDNSIngressFromContext(ctx); !ok {
		ctx = adapter.ContextWithRuntimeDNSIngress(ctx, r.dns)
	}
	// The leaf forks before its asynchronous exchange and holds through write.
	lease.View().Router().HijackDNSPacket(adapter.ContextWithRuntimeLease(ctx, lease), payload, writer, metadata)
}

func (r *RuntimeRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	rule, ok := r.structural.RuleSets[tag]
	return rule, ok
}

// Raw live rules cannot escape an admission. Existing display consumers use
// WithRuntimeRules; graph consumers bind their own leaf before construction.
func (*RuntimeRouter) Rules() []adapter.Rule { return nil }

func (r *RuntimeRouter) WithRuntimeRules(consume func([]adapter.Rule)) {
	lease, err := r.admission.Acquire()
	if err != nil {
		return
	}
	defer lease.Release()
	consume(lease.View().Router().Rules())
}

func (r *RuntimeRouter) NeedFindProcess() bool {
	lease, err := r.admission.Acquire()
	if err != nil {
		return r.structural.FindProcess
	}
	defer lease.Release()
	return lease.View().Router().NeedFindProcess()
}

func (r *RuntimeRouter) NeedFindNeighbor() bool {
	lease, err := r.admission.Acquire()
	if err != nil {
		return r.structural.FindNeighbor
	}
	defer lease.Release()
	return lease.View().Router().NeedFindNeighbor()
}

func (r *RuntimeRouter) NeighborResolver() adapter.NeighborResolver {
	lease, err := r.admission.Acquire()
	if err == nil {
		present := lease.View().Router().NeighborResolver() != nil
		lease.Release()
		if present {
			return &runtimeGatewayNeighbor{router: r}
		}
		return nil
	}
	if r.structural.NeighborView != nil {
		return r.structural.NeighborView()
	}
	return r.structural.Neighbor
}

// A stable gateway cannot export a raw graph-owned native reader after dropping
// admission. Each short lookup keeps the selected owner until the native/table
// lookup actually returns; graph consumers already capture their own leaf.
type runtimeGatewayNeighbor struct{ router *RuntimeRouter }

func (*runtimeGatewayNeighbor) Start() error { return nil }
func (*runtimeGatewayNeighbor) Close() error { return nil }
func (r *runtimeGatewayNeighbor) LookupMAC(address netip.Addr) (net.HardwareAddr, bool) {
	lease, err := r.router.admission.Acquire()
	if err != nil {
		return nil, false
	}
	defer lease.Release()
	resolver := lease.View().Router().NeighborResolver()
	if resolver == nil {
		return nil, false
	}
	return resolver.LookupMAC(address)
}

func (r *runtimeGatewayNeighbor) LookupHostname(address netip.Addr) (string, bool) {
	lease, err := r.router.admission.Acquire()
	if err != nil {
		return "", false
	}
	defer lease.Release()
	resolver := lease.View().Router().NeighborResolver()
	if resolver == nil {
		return "", false
	}
	return resolver.LookupHostname(address)
}

func (r *runtimeGatewayNeighbor) LookupAddresses(name string) []netip.Addr {
	lease, err := r.router.admission.Acquire()
	if err != nil {
		return nil
	}
	defer lease.Release()
	resolver := lease.View().Router().NeighborResolver()
	if resolver == nil {
		return nil
	}
	return resolver.LookupAddresses(name)
}

func (r *RuntimeRouter) AppendTracker(tracker adapter.ConnectionTracker) {
	if r.structural.AppendTracker != nil {
		r.structural.AppendTracker(tracker)
	}
}

func (r *RuntimeRouter) ResetNetwork() {
	if r.structural.ResetNetwork != nil {
		r.structural.ResetNetwork()
	}
}

type runtimeConn struct {
	net.Conn
	lease  adapter.RuntimeLease
	finish N.CloseHandlerFunc
}

func (c *runtimeConn) Close() error { err := c.Conn.Close(); c.finish(err); return err }

// Preserve protocol handshake capabilities without exposing Upstream or a raw
// carrier. A concurrent terminal callback may release the flow reservation, so
// each synchronous handshake owns a continuation through its actual return.
func runtimeHandshake(lease adapter.RuntimeLease, handshake func() error) error {
	operation, err := lease.Fork()
	if err != nil {
		return err
	}
	defer operation.Release()
	return handshake()
}

func (c *runtimeConn) ConnHandshakeSuccess(conn net.Conn) error {
	return runtimeHandshake(c.lease, func() error { return N.ReportConnHandshakeSuccess(c.Conn, conn) })
}

func (c *runtimeConn) HandshakeSuccess() error {
	return runtimeHandshake(c.lease, func() error {
		if handshake, ok := common.Cast[N.HandshakeSuccess](c.Conn); ok {
			return handshake.HandshakeSuccess()
		}
		return nil
	})
}

func (c *runtimeConn) HandshakeFailure(err error) error {
	return runtimeHandshake(c.lease, func() error {
		if handshake, ok := common.Cast[N.HandshakeFailure](c.Conn); ok {
			return handshake.HandshakeFailure(err)
		}
		return nil
	})
}

type runtimePacketConn struct {
	N.PacketConn
	lease  adapter.RuntimeLease
	finish N.CloseHandlerFunc
}

func (c *runtimePacketConn) Close() error { err := c.PacketConn.Close(); c.finish(err); return err }

// PacketWriter operates on caller-owned buffers. Preserve the exact allocation
// contract without exposing an Upstream carrier or a replaceable I/O path.
// The directional scalar boundary includes lazy reset semantics; ordinary int
// forwarding alone would incorrectly retain metadata from outer wrappers.
func (c *runtimePacketConn) ReaderBufferMetadata() N.ReaderBufferMetadata {
	return N.CalculateReaderBufferMetadata(c.PacketConn)
}

func (c *runtimePacketConn) WriterBufferMetadata() N.WriterBufferMetadata {
	return N.CalculateWriterBufferMetadata(c.PacketConn)
}

func (c *runtimePacketConn) PacketConnHandshakeSuccess(conn net.PacketConn) error {
	return runtimeHandshake(c.lease, func() error { return N.ReportPacketConnHandshakeSuccess(c.PacketConn, conn) })
}

func (c *runtimePacketConn) HandshakeSuccess() error {
	return runtimeHandshake(c.lease, func() error {
		if handshake, ok := common.Cast[N.HandshakeSuccess](c.PacketConn); ok {
			return handshake.HandshakeSuccess()
		}
		return nil
	})
}

func (c *runtimePacketConn) HandshakeFailure(err error) error {
	return runtimeHandshake(c.lease, func() error {
		if handshake, ok := common.Cast[N.HandshakeFailure](c.PacketConn); ok {
			return handshake.HandshakeFailure(err)
		}
		return nil
	})
}

var _ adapter.Router = (*RuntimeRouter)(nil)

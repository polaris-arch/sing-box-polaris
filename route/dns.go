package route

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	dnsOutbound "github.com/sagernet/sing-box/protocol/dns"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
)

// ProxyDNSDestination keeps the answer-family decision independent of the
// socket that carried the DNS question.
func (r *Router) ProxyDNSDestination(inbound, domain string) bool {
	kind := r.dnsDestinationOutbound(adapter.InboundContext{Inbound: inbound, Domain: domain}, N.NetworkTCP)
	return kind != "" && kind != C.TypeDirect && kind != C.TypeBlock
}

// DNSFallbackOutbound may disclose a name or issue a synthetic address.
// Preserve known client conditions but never use the resolver's port or transport
// as the protocol of the client's later connection.
func (r *Router) DNSFallbackOutbound(query *adapter.InboundContext) string {
	target := adapter.InboundContext{
		Inbound:            query.Inbound,
		Domain:             query.Domain,
		Source:             M.Socksaddr{Addr: query.Source.Addr},
		SourceMACAddress:   query.SourceMACAddress,
		SourceHostname:     query.SourceHostname,
		ProcessInfo:        query.ProcessInfo,
		ProcessLookupLevel: query.ProcessLookupLevel,
		IPVersion:          query.IPVersion,
		Network:            N.NetworkTCP,
		RuleSetRouter:      &R.DNSFallbackRuleSets{Router: r},
	}
	tcp := r.dnsDestinationOutbound(target, N.NetworkTCP)
	if tcp == "" {
		return ""
	}
	target.Network = N.NetworkUDP
	if r.dnsDestinationOutbound(target, N.NetworkUDP) != tcp {
		return ""
	}
	return tcp
}

func (r *Router) dnsDestinationOutbound(target adapter.InboundContext, network string) string {
	target.InboundType = C.TypeTun
	target.Destination = M.Socksaddr{Fqdn: target.Domain}
	if target.RuleSetRouter == nil {
		target.RuleSetRouter = r
	}
	outbound := r.outbound.Default()
	for _, rule := range r.rules {
		target.ResetRuleCache()
		if target.Network != "" {
			switch rule.Action().(type) {
			case *R.RuleActionRoute, *R.RuleActionBypass, *R.RuleActionReject:
				if R.DNSFallbackUncertain(rule, &target) {
					if target.Network == N.NetworkUDP && R.IsQUICRejection(rule) {
						continue
					}
					if target.IgnoreDestinationIPCIDRMatch && r.directDNSExclusion(rule) {
						continue
					}
					return ""
				}
			}
		}
		if !rule.Match(&target) {
			continue
		}
		if target.DeferredIPCIDRMatchGroups != 0 && target.IgnoreDestinationIPCIDRMatch && r.directDNSExclusion(rule) {
			continue
		}
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			outbound, _ = r.outbound.Outbound(action.Outbound)
		case *R.RuleActionBypass:
			if action.Outbound == "" {
				return ""
			}
			outbound, _ = r.outbound.Outbound(action.Outbound)
		case *R.RuleActionReject, *R.RuleActionHijackDNS:
			return ""
		default:
			continue
		}
		break
	}
	if outbound == nil {
		return ""
	}
	chain, err := resolveOutbound(outbound, network)
	leaf := chain[len(chain)-1]
	if err != nil {
		// The UDP check only rules out a different destination. A TCP-only
		// leaf such as SSH can still carry the name. An unselected group cannot.
		if _, group := leaf.(adapter.OutboundGroup); target.Network != N.NetworkUDP || group || leaf.Type() == C.TypeDirect {
			return ""
		}
	}
	kind := leaf.Type()
	// Before disclosing a name to the physical resolver, check the same
	// snapshot with as-yet unknown destination CIDRs allowed to match.
	// A GeoIP proxy rule can otherwise look like a miss followed by direct.
	if target.Network != "" && kind == C.TypeDirect && !target.IgnoreDestinationIPCIDRMatch {
		target.IgnoreDestinationIPCIDRMatch = true
		if r.dnsDestinationOutbound(target, network) != kind {
			return ""
		}
	}
	return kind
}

// An IP-only direct exception (e.g. a bootstrap server) cannot authorize
// the local lookup, but does not invalidate a later definite direct route.
func (r *Router) directDNSExclusion(rule adapter.Rule) bool {
	action, ok := rule.Action().(*R.RuleActionRoute)
	if !ok {
		return false
	}
	outbound, ok := r.outbound.Outbound(action.Outbound)
	return ok && outbound.Type() == C.TypeDirect
}

// A static DNS carrier has no RuntimeDNSRouter to enrich each query.
// Protocol handlers pass a private copy of the carrier metadata per request.
type socketDNSRouter struct {
	adapter.DNSRouter
	router *Router
}

func (r socketDNSRouter) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(*mDNS.Msg, error)) {
	r.router.searchProcessInfo(ctx, adapter.ContextFrom(ctx), true)
	r.DNSRouter.ExchangeAsync(ctx, message, options, callback)
}

func (r *Router) prepareDNSProcess(ctx context.Context, metadata *adapter.InboundContext) adapter.DNSRouter {
	if metadata.ProcessLookupLevel == adapter.ProcessLookupNone && metadata.ProcessInfo != nil {
		return r.dns
	}
	// A later DNS policy can require an owner. Keep the original socket
	// tuple before the carrier clears Destination, even after route overrides.
	if !metadata.OriginDestination.IsValid() {
		metadata.OriginDestination = metadata.RouteOriginalDestination
		if !metadata.OriginDestination.IsValid() {
			metadata.OriginDestination = metadata.Destination
		}
	}
	// Resolve the local socket with each query's current policy. An inbound
	// owner was preserved above; a socket lookup belongs to one admission.
	if r.recheckSocketOwner(true) && metadata.OriginDestination.IsIP() {
		metadata.ProcessInfo = nil
		metadata.ProcessLookupLevel = adapter.ProcessLookupNone
		if _, ok := adapter.RuntimeDNSIngressFromContext(ctx); !ok {
			return socketDNSRouter{r.dns, r}
		}
		return r.dns
	}
	r.searchProcessInfo(ctx, metadata, true)
	return r.dns
}

func (r *Router) hijackDNSStream(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	queryRouter := r.prepareDNSProcess(ctx, &metadata)
	err := N.ReportConnHandshakeSuccess(conn, conn)
	if err != nil {
		return E.Cause(err, "report handshake success")
	}
	ctx, queryRouter = adapter.RuntimeDNSCarrierContext(ctx, queryRouter)
	err = dnsOutbound.NewDNSConnection(ctx, queryRouter, conn, metadata)
	if E.IsClosedOrCanceled(err) {
		conn.Close()
		return nil
	}
	return err
}

func (r *Router) hijackDNSPacket(ctx context.Context, conn N.PacketConn, packetBuffers []*N.PacketBuffer, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {
	queryRouter := r.prepareDNSProcess(ctx, &metadata)
	err := N.ReportPacketConnHandshakeSuccess(conn, nil)
	if err != nil {
		N.ReleaseMultiPacketBuffer(packetBuffers)
		err = E.Cause(err, "report handshake success")
	} else {
		ctx, queryRouter = adapter.RuntimeDNSCarrierContext(ctx, queryRouter)
		err = dnsOutbound.NewDNSPacketConnection(ctx, queryRouter, conn, packetBuffers, metadata)
	}
	N.CloseOnHandshakeFailure(conn, onClose, err)
	if err != nil && !E.IsClosedOrCanceled(err) {
		return E.Cause(err, "process DNS packet")
	}
	return nil
}

func (r *Router) HijackDNSPacket(ctx context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	var message mDNS.Msg
	err := message.Unpack(payload)
	if err != nil {
		r.logger.ErrorContext(ctx, E.Cause(err, "process DNS packet: unpack request"))
		return
	}
	queryRouter := r.prepareDNSProcess(ctx, &metadata)
	destination := metadata.Destination
	metadata.Destination = M.Socksaddr{}
	var operation adapter.RuntimeLease
	if borrowed, ok := adapter.RuntimeLeaseFromContext(ctx); ok {
		if packet, ok := borrowed.(*runtimeMappingLease); ok && metadata.InboundType == C.TypeTun && metadata.ProcessInfo == nil && r.recheckSocketOwner(false) {
			m := packet.mappings
			m.access.Lock()
			if m.dnsPacketLevel != adapter.ProcessLookupNone {
				metadata.ProcessInfo, metadata.ProcessLookupLevel = m.dnsPacketOwner, m.dnsPacketLevel
				m.dnsPacketOwner, m.dnsPacketLevel = nil, adapter.ProcessLookupNone
			}
			m.access.Unlock()
		}
		operation, err = borrowed.Fork()
		if err != nil {
			return
		}
		ctx = adapter.ContextWithRuntimeLease(ctx, operation)
	}
	// A core-owned packet carrier admits current DNS policy for every query,
	// even if its writer/port still belongs to a retained older flow. The old
	// operation reservation above remains through the actual response write.
	if ingress, ok := adapter.RuntimeDNSIngressFromContext(ctx); ok {
		queryRouter = ingress
	}
	answers := &adapter.FakeIPAnswerBatch{}
	ctx = adapter.ContextWithFakeIPAnswerSink(ctx, answers)
	var completed sync.Once
	releaseOperation := func() {
		if operation != nil {
			completed.Do(operation.Release)
		}
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			answers.Abort()
			releaseOperation()
			panic(recovered)
		}
	}()
	queryRouter.ExchangeAsync(adapter.WithContext(ctx, &metadata), &message, adapter.DNSQueryOptions{}, func(response *mDNS.Msg, exchangeErr error) {
		defer releaseOperation()
		defer answers.Abort()
		if exchangeErr == nil {
			exchangeErr = r.writeDNSPacketResponse(&message, response, writer, destination, answers)
		}
		if exchangeErr != nil && !R.IsRejected(exchangeErr) && !E.IsClosedOrCanceled(exchangeErr) {
			r.logger.ErrorContext(ctx, E.Cause(exchangeErr, "process DNS packet"))
		}
	})
}

func (r *Router) writeDNSPacketResponse(message *mDNS.Msg, response *mDNS.Msg, writer N.PacketWriter, destination M.Socksaddr, answers *adapter.FakeIPAnswerBatch) error {
	responseBuffer, err := dns.TruncateDNSMessage(message, response, N.CalculateFrontHeadroom(writer), N.CalculateRearHeadroom(writer))
	if err != nil {
		return err
	}
	defer func() { answers.Delivered(time.Now()) }()
	return writer.WritePacket(responseBuffer, destination)
}

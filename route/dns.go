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

func (r *Router) prepareDNSProcess(ctx context.Context, metadata *adapter.InboundContext) {
	if metadata.ProcessLookupLevel == adapter.ProcessLookupNone && metadata.ProcessInfo != nil {
		return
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
	if _, ok := adapter.RuntimeDNSIngressFromContext(ctx); ok && r.recheckSocketOwner() &&
		metadata.OriginDestination.IsIP() {
		metadata.ProcessInfo = nil
		metadata.ProcessLookupLevel = adapter.ProcessLookupNone
		return
	}
	r.searchProcessInfo(ctx, metadata, true)
}

func (r *Router) hijackDNSStream(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	r.prepareDNSProcess(ctx, &metadata)
	err := N.ReportConnHandshakeSuccess(conn, conn)
	if err != nil {
		return E.Cause(err, "report handshake success")
	}
	ctx, queryRouter := adapter.RuntimeDNSCarrierContext(ctx, r.dns)
	err = dnsOutbound.NewDNSConnection(ctx, queryRouter, conn, metadata)
	if E.IsClosedOrCanceled(err) {
		conn.Close()
		return nil
	}
	return err
}

func (r *Router) hijackDNSPacket(ctx context.Context, conn N.PacketConn, packetBuffers []*N.PacketBuffer, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {
	r.prepareDNSProcess(ctx, &metadata)
	err := N.ReportPacketConnHandshakeSuccess(conn, nil)
	if err != nil {
		N.ReleaseMultiPacketBuffer(packetBuffers)
		err = E.Cause(err, "report handshake success")
	} else {
		ctx, queryRouter := adapter.RuntimeDNSCarrierContext(ctx, r.dns)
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
	r.prepareDNSProcess(ctx, &metadata)
	destination := metadata.Destination
	metadata.Destination = M.Socksaddr{}
	var operation adapter.RuntimeLease
	if borrowed, ok := adapter.RuntimeLeaseFromContext(ctx); ok {
		if packet, ok := borrowed.(*runtimeMappingLease); ok && metadata.InboundType == C.TypeTun && metadata.ProcessInfo == nil && r.recheckSocketOwner() {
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
	queryRouter := r.dns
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

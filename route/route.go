package route

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

const maxSniffPacketBuffers = 16

var defaultPacketSniffers = []sniff.PacketSniffer{
	sniff.DomainNameQuery,
	sniff.QUICClientHello,
	sniff.STUNMessage,
	sniff.UTP,
	sniff.UDPTracker,
	sniff.DTLSRecord,
	sniff.NTP,
}

type poolProbeRouteKey struct{}

// Deprecated: use RouteConnectionEx instead.
func (r *Router) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	done := make(chan any)
	r.RouteConnectionEx(ctx, conn, metadata, N.OnceClose(func(it error) {
		close(done)
	}))
	select {
	case <-done:
	case <-r.ctx.Done():
	}
	return nil
}

func (r *Router) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	err := r.routeConnection(ctx, conn, metadata, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		if E.IsClosedOrCanceled(err) || R.IsRejected(err) {
			r.logger.DebugContext(ctx, "connection closed: ", err)
		} else {
			r.logger.ErrorContext(ctx, err)
		}
	}
}

func (r *Router) routeConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {
	ctx, probeBinding, boundProbe := adapter.TakeProbeBinding(ctx)
	//nolint:staticcheck
	if metadata.InboundDetour != "" {
		if probeBinding.TicketMember != "" {
			closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
			return nil
		}
		if metadata.LastInbound == metadata.InboundDetour {
			return E.New("routing loop on detour: ", metadata.InboundDetour)
		}
		detour, loaded := r.inbound.Get(metadata.InboundDetour)
		if !loaded {
			return E.New("inbound detour not found: ", metadata.InboundDetour)
		}
		injectable, isInjectable := detour.(adapter.TCPInjectableInbound)
		if !isInjectable {
			return E.New("inbound detour is not TCP injectable: ", metadata.InboundDetour)
		}
		metadata.LastInbound = metadata.Inbound
		metadata.Inbound = metadata.InboundDetour
		metadata.InboundDetour = ""
		if boundProbe {
			ctx = adapter.ContextWithProbeBinding(ctx, probeBinding)
		}
		injectable.NewConnection(ctx, conn, metadata, onClose)
		return nil
	}
	if probeBinding.Graph.Incarnation != "" {
		lease, ok := adapter.RuntimeLeaseFromContext(ctx)
		if !ok || lease.View().Identity() != probeBinding.Graph {
			closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
			return nil
		}
	}
	var probeMember adapter.Outbound
	matchCtx := ctx
	probeDestination := metadata.Destination
	if probeBinding.TicketMember != "" {
		slot := strconv.FormatUint(uint64(probeBinding.TicketSlot), 10)
		selector, _ := r.outbound.Outbound("probe-selector-" + slot)
		group, selectable := selector.(interface {
			PoolProbeMember(string) (adapter.Outbound, bool)
		})
		if !selectable || metadata.Inbound != "probe-in-"+slot || metadata.InboundType != C.TypeHTTP {
			closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
			return nil
		}
		var available bool
		probeMember, available = group.PoolProbeMember(probeBinding.TicketMember)
		if !available {
			closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
			return nil
		}
		matchCtx = context.WithValue(ctx, poolProbeRouteKey{}, selector.Tag())
	}
	metadata.Network = N.NetworkTCP
	switch metadata.Destination.Fqdn {
	case mux.Destination.Fqdn:
		return E.New("global multiplex is deprecated since sing-box v1.7.0, enable multiplex in Inbound fields instead.")
	case vmess.MuxDestination.Fqdn:
		return E.New("global multiplex (v2ray legacy) not supported since sing-box v1.7.0.")
	case uot.MagicAddress:
		return E.New("global UoT not supported since sing-box v1.7.0.")
	case uot.LegacyMagicAddress:
		return E.New("global UoT (legacy) not supported since sing-box v1.7.0.")
	}
	if metadata.InboundType == C.TypeTun && metadata.Protocol == C.ProtocolDNS {
		N.CloseOnHandshakeFailure(conn, onClose, r.hijackDNSStream(ctx, conn, metadata))
		return nil
	}
	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = deadline.NewConn(conn)
	}
	selectedRule, _, buffers, _, err := r.matchRule(matchCtx, &metadata, conn, nil)
	if err != nil {
		buf.ReleaseMulti(buffers)
		return err
	}
	if probeMember != nil && (selectedRule == nil || metadata.Destination != probeDestination) {
		buf.ReleaseMulti(buffers)
		closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
		return nil
	}
	var selectedOutbound adapter.Outbound
	if selectedRule != nil {
		switch action := selectedRule.Action().(type) {
		case *R.RuleActionRoute:
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				buf.ReleaseMulti(buffers)
				return E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionBypass:
			if action.Outbound == "" {
				break
			}
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				buf.ReleaseMulti(buffers)
				return E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionReject:
			buf.ReleaseMulti(buffers)
			if action.Method == C.RuleActionRejectMethodReply {
				return E.New("reject method `reply` is not supported for TCP connections")
			}
			return action.Error(ctx)
		case *R.RuleActionHijackDNS:
			for _, buffer := range slices.Backward(buffers) {
				conn = bufio.NewCachedConn(conn, buffer)
			}
			N.CloseOnHandshakeFailure(conn, onClose, r.hijackDNSStream(ctx, conn, metadata))
			return nil
		}
	}
	if selectedRule == nil {
		selectedOutbound = r.outbound.Default()
	}
	// The compatibility path still uses a mutable selected member. Retain the
	// exact selection through its dial, and drop proof if publication retired it.
	resolvedMember := probeMember
	if probeMember == nil && probeBinding.Graph.Revision != 0 && probeBinding.OnVerified != nil {
		if selector, ok := selectedOutbound.(interface {
			EphemeralPoolProbe() bool
			ScopePoolProbeSelection(context.Context, uint64) (context.Context, adapter.Outbound, func() bool)
		}); ok && selector.EphemeralPoolProbe() {
			var current func() bool
			ctx, resolvedMember, current = selector.ScopePoolProbeSelection(ctx, probeBinding.Graph.Revision)
			if resolvedMember == nil {
				buf.ReleaseMulti(buffers)
				closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
				return nil
			}
			verify := probeBinding.OnVerified
			probeBinding.OnVerified = func() {
				if current() {
					verify()
				}
			}
		}
	}
	var chain []adapter.Outbound
	if resolvedMember != nil {
		chain, err = resolveOutbound(resolvedMember, N.NetworkTCP)
		chain = append([]adapter.Outbound{selectedOutbound}, chain...)
	} else {
		chain, err = resolveOutbound(selectedOutbound, N.NetworkTCP)
	}
	if boundProbe && !probeMemberMatches(metadata.Inbound, chain, probeBinding.Member) {
		buf.ReleaseMulti(buffers)
		closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
		return nil
	}
	if err != nil {
		buf.ReleaseMulti(buffers)
		return err
	}
	if resolvedMember != nil {
		ctx = urltest.ContextWithScopedProbe(ctx)
	}
	for _, buffer := range slices.Backward(buffers) {
		conn = bufio.NewCachedConn(conn, buffer)
	}
	if selectedRule != nil {
		metadata.RouteRule = selectedRule.String()
	}
	metadata.RouteOutbound = selectedOutbound.Tag()
	metadata.OutboundChain = chain
	manager, _ := r.connection.(*ConnectionManager)
	var health []func(context.Context)
	if manager != nil {
		health = captureURLTestDialFailure(chain)
	}
	for _, tracker := range r.trackers {
		conn = tracker.RoutedConnection(ctx, conn, metadata, selectedRule, selectedOutbound)
	}
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	var staleSelection error = net.ErrClosed
	if boundProbe {
		staleSelection = adapter.ErrProbeBindingMismatch
	}
	interruptChain := chain
	if probeMember != nil {
		// The first selector has no shared selection to interrupt. Nested
		// selectors still apply their normal interruption rules.
		interruptChain = chain[1:]
	}
	onClose, attached := registerInterrupt(interruptChain, N.NetworkTCP, conn, onClose, staleSelection)
	if !attached {
		return nil
	}
	// A bound legacy probe measures an exact member, even when another
	// member resolves to the same leaf. Ticket probes use a pinned member.
	if boundProbe && probeMember == nil {
		slot, ok := selectedOutbound.(adapter.OutboundGroup)
		if !ok || slot.Selected(N.NetworkTCP) != chain[1] {
			closeRouteHandshakeFailure(conn, onClose, adapter.ErrProbeBindingMismatch)
			return nil
		}
	}
	outbound := chain[len(chain)-1]
	if outboundHandler, isHandler := outbound.(adapter.ConnectionHandler); isHandler {
		outboundHandler.NewConnection(ctx, conn, metadata, onClose)
		return nil
	}
	if manager != nil {
		manager.newConnection(ctx, outbound, conn, metadata, onClose, probeBinding.OnVerified, health)
	} else {
		r.connection.NewConnection(ctx, outbound, conn, metadata, onClose)
	}
	return nil
}

func probeMemberMatches(inbound string, chain []adapter.Outbound, member adapter.ProbeMemberDigest) bool {
	slot, present := strings.CutPrefix(inbound, "probe-in-")
	return present && slot != "" && len(chain) > 1 &&
		chain[0].Tag() == "probe-selector-"+slot && sha256.Sum256([]byte(chain[1].Tag())) == member
}

// resolveOutbound retains the traversed chain on failure for probe member validation.
func resolveOutbound(outbound adapter.Outbound, network string) ([]adapter.Outbound, error) {
	chain := []adapter.Outbound{outbound}
	for {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			break
		}
		outbound = group.Selected(network)
		if outbound == nil {
			return chain, E.New(strings.ToUpper(network), " is not supported by outbound: ", group.Tag())
		}
		chain = append(chain, outbound)
	}
	if !common.Contains(outbound.Network(), network) {
		return chain, E.New(strings.ToUpper(network), " is not supported by outbound: ", outbound.Tag())
	}
	return chain, nil
}

const (
	routeInterruptPending = iota
	routeInterruptRequested
	routeInterruptArmed
)

type routeInterruptCloser struct {
	closer io.Closer
	state  atomic.Uint32
}

func (c *routeInterruptCloser) Close() error {
	// An interrupt can run inside an attachment callback. Leave the socket open
	// for the route to report failure until all groups have been checked.
	if c.state.CompareAndSwap(routeInterruptPending, routeInterruptRequested) {
		return nil
	}
	// Claim the close before calling out so another group can interrupt reentrantly.
	if c.state.CompareAndSwap(routeInterruptArmed, routeInterruptRequested) {
		return c.closer.Close()
	}
	return nil
}

func registerInterrupt(chain []adapter.Outbound, network string, closer io.Closer, onClose N.CloseHandlerFunc, staleSelection error) (N.CloseHandlerFunc, bool) {
	if len(chain) == 1 {
		return onClose, true
	}
	interruptCloser := &routeInterruptCloser{closer: closer}
	detach, current := attachRouteGroups(chain, network, interruptCloser)
	if !current || !interruptCloser.state.CompareAndSwap(routeInterruptPending, routeInterruptArmed) {
		detach()
		closeRouteHandshakeFailure(closer, onClose, staleSelection)
		return nil, false
	}
	return N.AppendClose(onClose, func(error) { detach() }), true
}

func attachRouteGroups(chain []adapter.Outbound, network string, closer *routeInterruptCloser) (func(), bool) {
	var removers []func()
	current := true
	leaf := chain[len(chain)-1]
	for i, outbound := range chain[:len(chain)-1] {
		group := outbound.(adapter.OutboundGroup)
		var detach func()
		if guarded, ok := group.(interface {
			AttachNetworkConnectionForSelection(string, io.Closer, adapter.Outbound, adapter.Outbound) (func(), bool)
		}); ok {
			detach, current = guarded.AttachNetworkConnectionForSelection(network, closer, chain[i+1], leaf)
		} else {
			detach = adapter.AttachOutboundGroupConnection(group, network, closer)
		}
		if !current {
			break
		}
		removers = append(removers, detach)
	}
	return func() {
		for _, remove := range removers {
			remove()
		}
	}, current
}

func closeRouteHandshakeFailure(closer io.Closer, onClose N.CloseHandlerFunc, cause error) {
	defer closer.Close()
	err := N.ReportHandshakeFailure(closer, cause)
	if err == nil {
		err = cause
	}
	// A managed connection's Close also finishes the flow. Report the route error first.
	if onClose != nil {
		onClose(err)
	}
}

func (r *Router) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	done := make(chan any)
	r.RoutePacketConnectionEx(ctx, conn, metadata, N.OnceClose(func(it error) {
		close(done)
	}))
	select {
	case <-done:
	case <-r.ctx.Done():
	}
	return nil
}

func (r *Router) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	err := r.routePacketConnection(ctx, conn, metadata, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		if E.IsClosedOrCanceled(err) || R.IsRejected(err) {
			r.logger.DebugContext(ctx, "connection closed: ", err)
		} else {
			r.logger.ErrorContext(ctx, err)
		}
	}
}

func (r *Router) routePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {
	//nolint:staticcheck
	if metadata.InboundDetour != "" {
		if metadata.LastInbound == metadata.InboundDetour {
			return E.New("routing loop on detour: ", metadata.InboundDetour)
		}
		detour, loaded := r.inbound.Get(metadata.InboundDetour)
		if !loaded {
			return E.New("inbound detour not found: ", metadata.InboundDetour)
		}
		injectable, isInjectable := detour.(adapter.UDPInjectableInbound)
		if !isInjectable {
			return E.New("inbound detour is not UDP injectable: ", metadata.InboundDetour)
		}
		metadata.LastInbound = metadata.Inbound
		metadata.Inbound = metadata.InboundDetour
		metadata.InboundDetour = ""
		injectable.NewPacketConnection(ctx, conn, metadata, onClose)
		return nil
	}
	// TODO: move to UoT
	metadata.Network = N.NetworkUDP

	if metadata.InboundType == C.TypeTun && metadata.Protocol == C.ProtocolDNS {
		return r.hijackDNSPacket(ctx, conn, nil, metadata, onClose)
	}
	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = deadline.NewPacketConn(bufio.NewNetPacketConn(conn))
	}
	selectedRule, _, _, packetBuffers, err := r.matchRule(ctx, &metadata, nil, conn)
	if err != nil {
		N.ReleaseMultiPacketBuffer(packetBuffers)
		return err
	}
	var selectedOutbound adapter.Outbound
	var selectReturn bool
	if selectedRule != nil {
		switch action := selectedRule.Action().(type) {
		case *R.RuleActionRoute:
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				N.ReleaseMultiPacketBuffer(packetBuffers)
				return E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionBypass:
			if action.Outbound == "" {
				break
			}
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				N.ReleaseMultiPacketBuffer(packetBuffers)
				return E.New("outbound not found: ", action.Outbound)
			}
		case *R.RuleActionReject:
			N.ReleaseMultiPacketBuffer(packetBuffers)
			if action.Method == C.RuleActionRejectMethodReply {
				return E.New("reject method `reply` is not supported for UDP connections")
			}
			return action.Error(ctx)
		case *R.RuleActionHijackDNS:
			return r.hijackDNSPacket(ctx, conn, packetBuffers, metadata, onClose)
		}
	}
	if selectedRule == nil || selectReturn {
		selectedOutbound = r.outbound.Default()
	}
	chain, err := resolveOutbound(selectedOutbound, N.NetworkUDP)
	if err != nil {
		N.ReleaseMultiPacketBuffer(packetBuffers)
		return err
	}
	joined, shareable := r.joinRelaySession(conn, &metadata, chain, packetBuffers)
	if joined {
		r.logger.DebugContext(ctx, "joined the association's session on outbound/", selectedOutbound.Type(), "[", selectedOutbound.Tag(), "]")
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
		return nil
	}
	for _, buffer := range slices.Backward(packetBuffers) {
		conn = bufio.NewCachedPacketConn(conn, buffer.Buffer, buffer.Destination)
		N.PutPacketBuffer(buffer)
	}
	if selectedRule != nil {
		metadata.RouteRule = selectedRule.String()
	}
	metadata.RouteOutbound = selectedOutbound.Tag()
	metadata.OutboundChain = chain
	manager, _ := r.connection.(*ConnectionManager)
	var health []func(context.Context)
	if manager != nil {
		health = captureURLTestDialFailure(chain)
	}
	for _, tracker := range r.trackers {
		conn = tracker.RoutedPacketConnection(ctx, conn, metadata, selectedRule, selectedOutbound)
	}
	if metadata.FakeIP {
		conn = newFakeIPNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
	}
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	ctx = context.WithValue(ctx, sharedSessionContextKey{}, shareable)
	onClose, attached := registerInterrupt(chain, N.NetworkUDP, conn, onClose, net.ErrClosed)
	if !attached {
		return nil
	}
	outbound := chain[len(chain)-1]
	if outboundHandler, isHandler := outbound.(adapter.PacketConnectionHandler); isHandler {
		outboundHandler.NewPacketConnection(ctx, conn, metadata, onClose)
	} else if manager != nil {
		manager.newPacketConnection(ctx, outbound, conn, metadata, onClose, health)
	} else {
		r.connection.NewPacketConnection(ctx, outbound, conn, metadata, onClose)
	}
	return nil
}

type sharedSessionContextKey struct{}

type relaySessionKey struct {
	outbound adapter.Outbound
	path     any // links the selected node to those now selected for its detour
	isIPv6   bool
	timeout  time.Duration
}

// joinRelaySession lets the targets of a SOCKS association on one outbound share
// its socket, unless they need their own address mapping or dial options.
func (r *Router) joinRelaySession(conn N.PacketConn, metadata *adapter.InboundContext, chain []adapter.Outbound, packets []*N.PacketBuffer) (joined, shareable bool) {
	session, ok := relaySession(conn).(interface {
		JoinSession(key any, packets []*N.PacketBuffer) (joined, shareable bool)
	})
	if !ok || !metadata.Destination.IsIP() || metadata.FakeIP || metadata.RouteOriginalDestination.IsValid() ||
		len(metadata.DestinationAddresses) > 0 || metadata.UDPConnect || metadata.NetworkStrategy != nil {
		return false, false
	}
	selected := chain[len(chain)-1]
	if bound, ok := selected.(interface{ PacketConnBoundToDestination(M.Socksaddr) bool }); ok && bound.PacketConnBoundToDestination(metadata.Destination) {
		return false, false
	}
	var path any
	for pending := []adapter.Outbound{selected}; len(pending) > 0; pending = pending[1:] {
		if pending[0] == nil {
			continue
		}
		path = [2]any{pending[0], path}
		if group, isGroup := pending[0].(adapter.OutboundGroup); isGroup {
			tcp, udp := group.Selected(N.NetworkTCP), group.Selected(N.NetworkUDP)
			pending = append(pending, udp)
			if tcp != udp {
				pending = append(pending, tcp)
			}
			continue
		}
		for _, tag := range pending[0].Dependencies() {
			detour, _ := r.outbound.Outbound(tag)
			pending = append(pending, detour)
		}
	}
	joined, shareable = session.JoinSession(relaySessionKey{chain[0], path, metadata.Destination.IsIPv6(), metadata.UDPTimeout}, packets)
	if shareable && metadata.UDPTimeout == 0 {
		// The association's idle timeout applies, not a guess from one target.
		metadata.UDPTimeout = -1
	}
	return
}

func relaySession(conn N.PacketConn) N.PacketConn {
	if owned, ok := conn.(*runtimePacketConn); ok {
		return owned.PacketConn
	}
	return conn
}

func (r *Router) PreMatch(metadata adapter.InboundContext, firstPacket []byte) adapter.PreMatchResult {
	return r.PreMatchContext(r.ctx, metadata, firstPacket)
}

func (r *Router) PreMatchContext(ctx context.Context, metadata adapter.InboundContext, firstPacket []byte) (result adapter.PreMatchResult) {
	ctx = log.ContextWithNewID(ctx)
	metadata.PreMatch = true
	continueResult := adapter.PreMatchResult{Action: adapter.PreMatchContinue}
	packetDestination := metadata.Destination
	err := r.prepareMatchMetadata(ctx, &metadata)
	if err != nil {
		return continueResult
	}
	if metadata.InboundType == C.TypeTun && metadata.ProcessInfo != nil && metadata.ProcessInfo.SocketOwnerValid != nil {
		defer func() {
			result.SocketOwnerValid = metadata.ProcessInfo.SocketOwnerValid
		}()
	}
	for currentRuleIndex, currentRule := range r.rules {
		metadata.ResetRuleCache()
		if !currentRule.Match(&metadata) {
			continue
		}
		ruleDescription := currentRule.String()
		if ruleDescription != "" {
			r.logger.DebugContext(ctx, "pre-match[", currentRuleIndex, "] ", currentRule, " => ", currentRule.Action())
		} else {
			r.logger.DebugContext(ctx, "pre-match[", currentRuleIndex, "] => ", currentRule.Action())
		}
		switch action := currentRule.Action().(type) {
		case *R.RuleActionSniff:
			if metadata.Network == N.NetworkICMP {
				continue
			}
			if metadata.Network != N.NetworkUDP || len(firstPacket) == 0 {
				return continueResult
			}
			if sniff.Skip(&metadata) || metadata.Protocol != "" {
				continue
			}
			if len(action.PacketSniffers) == 0 && len(action.StreamSniffers) > 0 {
				continue
			}
			if slices.Equal(metadata.SnifferNames, action.SnifferNames) && metadata.SniffError != nil {
				continue
			}
			packetSniffers := action.PacketSniffers
			if len(packetSniffers) == 0 {
				packetSniffers = defaultPacketSniffers
			}
			sniffErr := sniff.PeekPacket(ctx, &metadata, firstPacket, packetSniffers...)
			metadata.SnifferNames = action.SnifferNames
			metadata.SniffError = sniffErr
			if sniffErr != nil {
				if errors.Is(sniffErr, sniff.ErrNeedMoreData) {
					return continueResult
				}
				continue
			}
			if metadata.Domain != "" && metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.Domain, ", client: ", metadata.Client)
			} else if metadata.Domain != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.Domain)
			} else if metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", client: ", metadata.Client)
			} else {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol)
			}
		case *R.RuleActionRouteOptions:
			applyRouteOptionsOverride(&metadata, action)
		case *R.RuleActionRoute:
			applyRouteOptionsOverride(&metadata, &action.RuleActionRouteOptions)
			return r.preMatchFlow(ctx, &metadata, packetDestination, currentRule, action.Outbound)
		case *R.RuleActionBypass:
			applyRouteOptionsOverride(&metadata, &action.RuleActionRouteOptions)
			if action.Outbound == "" {
				if metadata.Destination.IsDomain() || metadata.Destination != packetDestination {
					return continueResult
				}
				return adapter.PreMatchResult{Action: adapter.PreMatchBypass}
			}
			if metadata.Destination.IsDomain() || metadata.Destination != packetDestination {
				return r.preMatchFlow(ctx, &metadata, packetDestination, currentRule, action.Outbound)
			}
			result := r.preMatchFlow(ctx, &metadata, packetDestination, currentRule, action.Outbound)
			if result.Action != adapter.PreMatchFlow {
				return adapter.PreMatchResult{Action: adapter.PreMatchBypass}
			}
			result.Action = adapter.PreMatchBypass
			return result
		case *R.RuleActionReject:
			rejectErr := action.Error(r.ctx)
			if rejectErr == nil && metadata.Network == N.NetworkICMP {
				return continueResult
			}
			if errors.Is(rejectErr, R.ErrDrop) {
				return adapter.PreMatchResult{Action: adapter.PreMatchDrop}
			}
			return adapter.PreMatchResult{Action: adapter.PreMatchReject}
		case *R.RuleActionHijackDNS:
			if metadata.Network != N.NetworkUDP {
				return continueResult
			}
			// TUN hands this verdict directly to one DNS datagram, without
			// caching it as a flow. Keep the attempted level even when the
			// sender was unknown. A stronger DNS policy can still look it up.
			if metadata.InboundType == C.TypeTun && metadata.ProcessLookupLevel != adapter.ProcessLookupNone && r.recheckSocketOwner(false) {
				lease, _ := adapter.RuntimeLeaseFromContext(ctx)
				if packet, ok := lease.(*runtimeMappingLease); ok {
					packet.mappings.access.Lock()
					packet.mappings.dnsPacketLevel = metadata.ProcessLookupLevel
					packet.mappings.dnsPacketOwner = metadata.ProcessInfo
					packet.mappings.access.Unlock()
				}
			}
			return adapter.PreMatchResult{Action: adapter.PreMatchHijackDNS}
		case *R.RuleActionResolve:
			resolveErr := r.actionResolve(adapter.WithContext(ctx, &metadata), &metadata, action)
			if resolveErr != nil {
				r.logger.DebugContext(ctx, "pre-match[", currentRuleIndex, "] ", currentRule, " => ", action, ": ", resolveErr)
				return adapter.PreMatchResult{Action: adapter.PreMatchReject}
			}
		default:
			return continueResult
		}
	}
	return r.preMatchFlow(ctx, &metadata, packetDestination, nil, "")
}

func applyRouteOptionsOverride(metadata *adapter.InboundContext, routeOptions *R.RuleActionRouteOptions) {
	if routeOptions.OverrideAddress.IsValid() {
		metadata.Destination = M.Socksaddr{
			Addr: routeOptions.OverrideAddress.Addr,
			Port: metadata.Destination.Port,
			Fqdn: routeOptions.OverrideAddress.Fqdn,
		}
	}
	if routeOptions.OverridePort > 0 {
		metadata.Destination = M.Socksaddr{
			Addr: metadata.Destination.Addr,
			Port: routeOptions.OverridePort,
			Fqdn: metadata.Destination.Fqdn,
		}
	}
	if routeOptions.UDPTimeout > 0 {
		metadata.UDPTimeout = routeOptions.UDPTimeout
	}
}

func (r *Router) preMatchFlow(ctx context.Context, metadata *adapter.InboundContext, packetDestination M.Socksaddr, matchedRule adapter.Rule, outboundTag string) adapter.PreMatchResult {
	continueResult := adapter.PreMatchResult{Action: adapter.PreMatchContinue}
	var outbound adapter.Outbound
	if outboundTag == "" {
		outbound = r.outbound.Default()
	} else {
		var loaded bool
		outbound, loaded = r.outbound.Outbound(outboundTag)
		if !loaded {
			return continueResult
		}
	}
	chain, err := resolveOutbound(outbound, metadata.Network)
	if err != nil {
		return continueResult
	}
	outbound = chain[len(chain)-1]
	flowOutbound, isFlowOutbound := outbound.(adapter.FlowOutbound)
	if !isFlowOutbound {
		return continueResult
	}
	flowAction := flowOutbound.PreMatchFlow(metadata.Network, metadata.Destination.Addr)
	if flowAction != adapter.PreMatchFlow {
		return adapter.PreMatchResult{Action: flowAction, Outbound: outbound}
	}
	result := adapter.PreMatchResult{Action: adapter.PreMatchFlow, Outbound: outbound}
	if metadata.Network == N.NetworkUDP {
		if metadata.UDPTimeout > 0 {
			result.UDPTimeout = metadata.UDPTimeout
		} else {
			protocol := metadata.Protocol
			if protocol == "" {
				protocol = C.PortProtocols[metadata.Destination.Port]
			}
			if protocol != "" {
				result.UDPTimeout = C.ProtocolTimeouts[protocol]
			}
		}
	}
	if metadata.Destination.IsDomain() {
		if !metadata.FakeIP {
			return continueResult
		}
		var newDestination netip.Addr
		for _, address := range metadata.DestinationAddresses {
			if address.Is4() == packetDestination.IsIPv4() {
				newDestination = address
				break
			}
		}
		if !newDestination.IsValid() {
			if len(metadata.DestinationAddresses) == 0 {
				r.logger.WarnContext(ctx, "pre-match: reject ", metadata.Network, " connection from ", metadata.Source.AddrString(), " to fake destination ", metadata.Destination.Fqdn, ": a resolve action is required before routing to outbound/", outbound.Type(), "[", outbound.Tag(), "]")
			} else {
				r.logger.DebugContext(ctx, "pre-match: reject ", metadata.Network, " connection from ", metadata.Source.AddrString(), " to fake destination ", metadata.Destination.Fqdn, ": no resolved address for this address family")
			}
			return adapter.PreMatchResult{Action: adapter.PreMatchReject}
		}
		flowAction = flowOutbound.PreMatchFlow(metadata.Network, newDestination)
		if flowAction != adapter.PreMatchFlow {
			return adapter.PreMatchResult{Action: flowAction, Outbound: outbound}
		}
		result.Destination = netip.AddrPortFrom(newDestination, metadata.Destination.Port)
	} else if metadata.Destination != packetDestination {
		result.Destination = metadata.Destination.AddrPort()
	}
	metadata.OutboundChain = chain
	metadataCopy := *metadata
	result.NewTracker = func() tun.FlowTracker {
		r.logger.InfoContext(ctx, "pre-match: forward ", metadataCopy.Network, " connection from ", metadataCopy.Source, " to ", metadataCopy.Destination, " via outbound/", outbound.Type(), "[", outbound.Tag(), "]")
		flowTrackers := make([]tun.FlowTracker, 0, len(r.trackers)+2)
		flowTrackers = append(flowTrackers, adapter.NewFlowLogger(ctx, r.logger))
		flowInterrupter := newFlowInterrupter(chain, metadataCopy.Network)
		if flowInterrupter != nil {
			flowTrackers = append(flowTrackers, flowInterrupter)
		}
		for _, tracker := range r.trackers {
			flowTracker := tracker.RoutedFlow(ctx, metadataCopy, matchedRule, outbound)
			if flowTracker != nil {
				flowTrackers = append(flowTrackers, flowTracker)
			}
		}
		var flowTracker tun.FlowTracker = &multiFlowTracker{trackers: flowTrackers}
		if len(flowTrackers) == 1 {
			flowTracker = flowTrackers[0]
		}
		lease, _ := adapter.RuntimeLeaseFromContext(ctx)
		if _, routed := lease.(*runtimeMappingLease); routed {
			return &runtimePortFlowTracker{FlowTracker: flowTracker, ctx: ctx, outbound: outbound}
		}
		return flowTracker
	}
	return result
}

func anchorRuntimeFlow(ctx context.Context, outbound adapter.Outbound) {
	lease, _ := adapter.RuntimeLeaseFromContext(ctx)
	// Only the runtime router gives a routed flow its own lineage. A direct
	// caller of the leaf may still be using its reservation for other work.
	flow, ok := lease.(*runtimeMappingLease)
	if !ok {
		return
	}
	view, ok := flow.View().(adapter.RuntimeOutboundView)
	if !ok {
		return
	}
	if id, found := view.RuntimeOutboundResource(outbound); found {
		flow.AnchorResource(id)
	}
}

func (r *Router) prepareMatchMetadata(ctx context.Context, metadata *adapter.InboundContext) error {
	r.searchProcessInfo(ctx, metadata, false)
	if r.neighborResolver != nil && metadata.SourceMACAddress == nil && metadata.Source.Addr.IsValid() {
		mac, macFound := r.neighborResolver.LookupMAC(metadata.Source.Addr)
		if macFound {
			metadata.SourceMACAddress = mac
		}
		hostname, hostnameFound := r.neighborResolver.LookupHostname(metadata.Source.Addr)
		if hostnameFound {
			metadata.SourceHostname = hostname
			if macFound {
				r.logger.InfoContext(ctx, "found neighbor: ", mac, ", hostname: ", hostname)
			} else {
				r.logger.InfoContext(ctx, "found neighbor hostname: ", hostname)
			}
		} else if macFound {
			r.logger.InfoContext(ctx, "found neighbor: ", mac)
		}
	}
	protection, protected := adapter.FakeIPProtectionFromContext(r.ctx)
	runtimeDomain, runtimeRecognized := "", false
	if protected && metadata.Destination.Addr.IsValid() {
		var err error
		runtimeDomain, runtimeRecognized, err = recognizeRuntimeFakeIP(ctx, protection, metadata.Destination.Addr)
		if err != nil {
			return err
		}
	}
	if runtimeRecognized {
		metadata.OriginDestination = metadata.Destination
		metadata.Destination = M.Socksaddr{Fqdn: runtimeDomain, Port: metadata.Destination.Port}
		metadata.FakeIP = true
		r.logger.DebugContext(ctx, "found fakeip domain: ", runtimeDomain)
	} else if !protected && metadata.Destination.Addr.IsValid() && r.dnsTransport.FakeIP() != nil && r.dnsTransport.FakeIP().Store().Contains(metadata.Destination.Addr) {
		domain, loaded := r.dnsTransport.FakeIP().Store().Lookup(metadata.Destination.Addr)
		if !loaded {
			return E.New("missing fakeip record, try enable `experimental.cache_file`")
		}
		if domain != "" {
			metadata.OriginDestination = metadata.Destination
			metadata.Destination = M.Socksaddr{
				Fqdn: domain,
				Port: metadata.Destination.Port,
			}
			metadata.FakeIP = true
			metadata.ECHPublicName = r.dns.LookupECHPublicName(domain)
			r.logger.DebugContext(ctx, "found fakeip domain: ", domain)
		}
	} else if metadata.Domain == "" {
		domain, loaded := r.dns.LookupReverseMapping(metadata.Destination.Addr)
		if loaded {
			metadata.Domain = domain
			metadata.ECHPublicName = r.dns.LookupECHPublicName(domain)
			r.logger.DebugContext(ctx, "found reverse mapped domain: ", metadata.Domain)
		}
	}
	if metadata.Destination.IsIPv4() {
		metadata.IPVersion = 4
	} else if metadata.Destination.IsIPv6() {
		metadata.IPVersion = 6
	}
	return nil
}

func (r *Router) matchRule(
	ctx context.Context, metadata *adapter.InboundContext,
	inputConn net.Conn, inputPacketConn N.PacketConn,
) (
	selectedRule adapter.Rule, selectedRuleIndex int,
	buffers []*buf.Buffer, packetBuffers []*N.PacketBuffer, fatalErr error,
) {
	fatalErr = r.prepareMatchMetadata(ctx, metadata)
	if fatalErr != nil {
		return
	}
	// A local SOCKS client can hand off both sockets without changing the
	// relay or destination. Re-admit that target when its owner changes.
	if (metadata.InboundType == C.TypeSOCKS || metadata.InboundType == C.TypeMixed) &&
		(r.hasProcessRoute || r.ruleSetProcessRoute.Load()) &&
		metadata.ProcessInfo != nil && metadata.ProcessInfo.RelayOwnerValid != nil {
		if target, ok := relaySession(inputPacketConn).(interface{ SetSocketOwnerCheck(func() bool) }); ok {
			target.SetSocketOwnerCheck(metadata.ProcessInfo.RelayOwnerValid)
		}
	}
	probeSelector, scoped := ctx.Value(poolProbeRouteKey{}).(string)

match:
	for currentRuleIndex, currentRule := range r.rules {
		metadata.ResetRuleCache()
		if !currentRule.Match(metadata) {
			continue
		}
		if scoped {
			action, ok := currentRule.Action().(*R.RuleActionRoute)
			if !ok || action.Outbound != probeSelector {
				fatalErr = adapter.ErrProbeBindingMismatch
				return
			}
		}
		ruleDescription := currentRule.String()
		if ruleDescription != "" {
			r.logger.DebugContext(ctx, "match[", currentRuleIndex, "] ", currentRule, " => ", currentRule.Action())
		} else {
			r.logger.DebugContext(ctx, "match[", currentRuleIndex, "] => ", currentRule.Action())
		}
		var routeOptions *R.RuleActionRouteOptions
		switch action := currentRule.Action().(type) {
		case *R.RuleActionRoute:
			routeOptions = &action.RuleActionRouteOptions
		case *R.RuleActionRouteOptions:
			routeOptions = action
		case *R.RuleActionBypass:
			if action.Outbound != "" {
				routeOptions = &action.RuleActionRouteOptions
			}
		}
		if routeOptions != nil {
			// TODO: add nat
			if (routeOptions.OverrideAddress.IsValid() || routeOptions.OverridePort > 0) && !metadata.RouteOriginalDestination.IsValid() {
				metadata.RouteOriginalDestination = metadata.Destination
			}
			if routeOptions.OverrideAddress.IsValid() {
				metadata.DestinationAddresses = nil
			}
			applyRouteOptionsOverride(metadata, routeOptions)
			if routeOptions.NetworkStrategy != nil {
				metadata.NetworkStrategy = routeOptions.NetworkStrategy
			}
			if routeOptions.FallbackDelay != 0 {
				metadata.FallbackDelay = routeOptions.FallbackDelay
			}
			if routeOptions.UDPDisableDomainUnmapping {
				metadata.UDPDisableDomainUnmapping = true
			}
			if routeOptions.UDPConnect {
				metadata.UDPConnect = true
			}
			if routeOptions.UDPTimeout > 0 {
				metadata.UDPTimeout = routeOptions.UDPTimeout
			}
			if routeOptions.TLSFragment {
				metadata.TLSFragment = true
				metadata.TLSFragmentFallbackDelay = routeOptions.TLSFragmentFallbackDelay
			}
			if routeOptions.TLSRecordFragment {
				metadata.TLSRecordFragment = true
			}
			if routeOptions.TLSSpoof != "" {
				metadata.TLSSpoof = routeOptions.TLSSpoof
				metadata.TLSSpoofMethod = routeOptions.TLSSpoofMethod
			}
		}
		switch action := currentRule.Action().(type) {
		case *R.RuleActionSniff:
			newBuffer, newPacketBuffers, newErr := r.actionSniff(ctx, metadata, action, inputConn, inputPacketConn, buffers, packetBuffers)
			if newBuffer != nil {
				buffers = append(buffers, newBuffer)
			} else if len(newPacketBuffers) > 0 {
				packetBuffers = append(packetBuffers, newPacketBuffers...)
			}
			if newErr != nil {
				fatalErr = newErr
				return
			}
		case *R.RuleActionResolve:
			fatalErr = r.actionResolve(ctx, metadata, action)
			if fatalErr != nil {
				return
			}
		}
		actionType := currentRule.Action().Type()
		if actionType == C.RuleActionTypeRoute ||
			actionType == C.RuleActionTypeReject ||
			actionType == C.RuleActionTypeHijackDNS {
			selectedRule = currentRule
			selectedRuleIndex = currentRuleIndex
			break match
		}
		if actionType == C.RuleActionTypeBypass {
			bypassAction := currentRule.Action().(*R.RuleActionBypass)
			if bypassAction.Outbound == "" {
				continue match
			}
			selectedRule = currentRule
			selectedRuleIndex = currentRuleIndex
			break match
		}
	}
	return
}

func (r *Router) actionSniff(
	ctx context.Context, metadata *adapter.InboundContext, action *R.RuleActionSniff,
	inputConn net.Conn, inputPacketConn N.PacketConn, inputBuffers []*buf.Buffer, inputPacketBuffers []*N.PacketBuffer,
) (buffer *buf.Buffer, packetBuffers []*N.PacketBuffer, fatalErr error) {
	if sniff.Skip(metadata) {
		r.logger.DebugContext(ctx, "sniff skipped due to port considered as server-first")
		return
	} else if metadata.Protocol != "" {
		r.logger.DebugContext(ctx, "duplicate sniff skipped")
		return
	}
	if inputConn != nil {
		if len(action.StreamSniffers) == 0 && len(action.PacketSniffers) > 0 {
			return
		} else if slices.Equal(metadata.SnifferNames, action.SnifferNames) && metadata.SniffError != nil && !errors.Is(metadata.SniffError, sniff.ErrNeedMoreData) {
			r.logger.DebugContext(ctx, "packet sniff skipped due to previous error: ", metadata.SniffError)
			return
		}
		var streamSniffers []sniff.StreamSniffer
		if len(action.StreamSniffers) > 0 {
			streamSniffers = action.StreamSniffers
		} else {
			streamSniffers = []sniff.StreamSniffer{
				sniff.TLSClientHello,
				sniff.HTTPHost,
				sniff.StreamDomainNameQuery,
				sniff.BitTorrent,
				sniff.SSH,
				sniff.RDP,
			}
		}
		sniffBuffer := buf.NewPacket()
		err := sniff.PeekStream(
			ctx,
			metadata,
			inputConn,
			inputBuffers,
			sniffBuffer,
			action.Timeout,
			streamSniffers...,
		)
		metadata.SnifferNames = action.SnifferNames
		metadata.SniffError = err
		if err == nil {
			if metadata.Domain != "" && metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed protocol: ", metadata.Protocol, ", domain: ", metadata.Domain, ", client: ", metadata.Client)
			} else if metadata.Domain != "" {
				r.logger.DebugContext(ctx, "sniffed protocol: ", metadata.Protocol, ", domain: ", metadata.Domain)
			} else {
				r.logger.DebugContext(ctx, "sniffed protocol: ", metadata.Protocol)
			}
		}
		if !sniffBuffer.IsEmpty() {
			buffer = sniffBuffer
		} else {
			sniffBuffer.Release()
		}
	} else if inputPacketConn != nil {
		if len(action.PacketSniffers) == 0 && len(action.StreamSniffers) > 0 {
			return
		} else if slices.Equal(metadata.SnifferNames, action.SnifferNames) && metadata.SniffError != nil && !errors.Is(metadata.SniffError, sniff.ErrNeedMoreData) {
			r.logger.DebugContext(ctx, "packet sniff skipped due to previous error: ", metadata.SniffError)
			return
		}
		defer func() {
			metadata.SniffContext = nil
		}()
		quicMoreData := func() bool {
			return slices.Equal(metadata.SnifferNames, action.SnifferNames) && errors.Is(metadata.SniffError, sniff.ErrNeedMoreData)
		}
		var packetSniffers []sniff.PacketSniffer
		if len(action.PacketSniffers) > 0 {
			packetSniffers = action.PacketSniffers
		} else {
			packetSniffers = defaultPacketSniffers
		}
		sniffTimeout := C.ReadPayloadTimeout
		if action.Timeout > 0 {
			sniffTimeout = action.Timeout
		}
		deadline := time.Now().Add(sniffTimeout)
		var err error
		for _, packetBuffer := range inputPacketBuffers {
			if quicMoreData() {
				err = sniff.PeekPacket(
					ctx,
					metadata,
					packetBuffer.Buffer.Bytes(),
					sniff.QUICClientHello,
				)
			} else {
				err = sniff.PeekPacket(
					ctx, metadata,
					packetBuffer.Buffer.Bytes(),
					packetSniffers...,
				)
			}
			metadata.SnifferNames = action.SnifferNames
			metadata.SniffError = err
			if errors.Is(err, sniff.ErrNeedMoreData) {
				// TODO: replace with generic message when there are more multi-packet protocols
				r.logger.DebugContext(ctx, "attempt to sniff fragmented QUIC client hello")
				continue
			}
			goto finally
		}
		for len(inputPacketBuffers)+len(packetBuffers) < maxSniffPacketBuffers {
			var (
				sniffBuffer = buf.NewPacket()
				destination M.Socksaddr
				done        = make(chan struct{})
			)
			go func() {
				inputPacketConn.SetReadDeadline(deadline)
				destination, err = inputPacketConn.ReadPacket(sniffBuffer)
				inputPacketConn.SetReadDeadline(time.Time{})
				close(done)
			}()
			select {
			case <-done:
			case <-ctx.Done():
				inputPacketConn.Close()
				fatalErr = ctx.Err()
				return
			}
			if err != nil {
				sniffBuffer.Release()
				if !E.IsTimeout(err) {
					fatalErr = err
					return
				}
			} else {
				if quicMoreData() {
					err = sniff.PeekPacket(
						ctx,
						metadata,
						sniffBuffer.Bytes(),
						sniff.QUICClientHello,
					)
				} else {
					err = sniff.PeekPacket(
						ctx, metadata,
						sniffBuffer.Bytes(),
						packetSniffers...,
					)
				}
				packetBuffer := N.NewPacketBuffer()
				*packetBuffer = N.PacketBuffer{
					Buffer:      sniffBuffer,
					Destination: destination,
				}
				packetBuffers = append(packetBuffers, packetBuffer)
				metadata.SnifferNames = action.SnifferNames
				metadata.SniffError = err
				if errors.Is(err, sniff.ErrNeedMoreData) {
					// TODO: replace with generic message when there are more multi-packet protocols
					r.logger.DebugContext(ctx, "attempt to sniff fragmented QUIC client hello")
					continue
				}
			}
			goto finally
		}
	finally:
		if err == nil {
			if metadata.Domain != "" && metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.Domain, ", client: ", metadata.Client)
			} else if metadata.Domain != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", domain: ", metadata.Domain)
			} else if metadata.Client != "" {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol, ", client: ", metadata.Client)
			} else {
				r.logger.DebugContext(ctx, "sniffed packet protocol: ", metadata.Protocol)
			}
		}
	}
	return
}

func (r *Router) actionResolve(ctx context.Context, metadata *adapter.InboundContext, action *R.RuleActionResolve) error {
	if metadata.Destination.IsDomain() {
		var transport adapter.DNSTransport
		if action.Server != "" {
			var loaded bool
			transport, loaded = r.dnsTransport.Transport(action.Server)
			if !loaded {
				return E.New("DNS server not found: ", action.Server)
			}
		}
		addresses, err := r.dns.Lookup(adapter.WithContext(ctx, metadata), metadata.Destination.Fqdn, adapter.DNSQueryOptions{
			Transport:              transport,
			Strategy:               action.Strategy,
			DisableCache:           action.DisableCache,
			DisableOptimisticCache: action.DisableOptimisticCache,
			RewriteTTL:             action.RewriteTTL,
			Timeout:                action.Timeout,
			ClientSubnet:           action.ClientSubnet,
		})
		if err != nil {
			return err
		}
		metadata.DestinationAddresses = addresses
		r.logger.DebugContext(ctx, "resolved [", strings.Join(F.MapToString(metadata.DestinationAddresses), " "), "]")
	}
	return nil
}

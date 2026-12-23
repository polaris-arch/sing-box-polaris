package route

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/common/tlsfragment"
	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/constant/goos"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

var _ adapter.ConnectionManager = (*ConnectionManager)(nil)

// Each dial holds its TLS state and goroutine stacks until the handshake ends.
// The iOS Network Extension shares one 50 MB process limit with the TUN stack,
// so a burst after connecting queues there; elsewhere the bound is never hit.
const connectionDialLimit = goos.IsIos*48 + (1-goos.IsIos)*math.MaxInt32

type ConnectionManager struct {
	closed          bool // guarded by access
	tasks           sync.WaitGroup
	diagnosticTasks atomic.Uint64
	finalOnce       sync.Once
	flows           map[*connectionFlow]struct{} // guarded by access
	closeOnce       sync.Once
	closeErr        error
	logger          logger.ContextLogger
	trafficStats    *trafficcontrol.Manager
	access          sync.Mutex
	connections     list.List[io.Closer]
	dialing         chan struct{}
}

func NewConnectionManager(ctx context.Context, logger logger.ContextLogger) *ConnectionManager {
	m := &ConnectionManager{
		logger:  logger,
		dialing: make(chan struct{}, connectionDialLimit),
	}
	if (C.IsAndroid || C.IsIos) && !C.IsTvOS {
		m.trafficStats = service.PtrFromContext[trafficcontrol.Manager](ctx)
	}
	return m
}

// reserveDial waits for a dial slot for a proxy handshake. Direct and block
// outbounds start none, bridge dialers already run under their outer flow's
// slot, and probes must not measure the queue. A wait past the connect timeout
// dials without a slot rather than queue behind dials to an unreachable node.
func (m *ConnectionManager) reserveDial(ctx context.Context, this N.Dialer, probe bool) (func(), error) {
	outbound, isOutbound := this.(adapter.Outbound)
	if probe || !isOutbound || outbound.Type() == C.TypeDirect || outbound.Type() == C.TypeBlock {
		return func() {}, nil
	}
	select {
	case m.dialing <- struct{}{}:
		return func() { <-m.dialing }, nil
	default:
	}
	timeout := time.NewTimer(C.TCPConnectTimeout)
	defer timeout.Stop()
	select {
	case m.dialing <- struct{}{}:
		return func() { <-m.dialing }, nil
	case <-timeout.C:
		return func() {}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (m *ConnectionManager) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(m.closeRuntimeTasks)
	return nil
}

func (m *ConnectionManager) Count() int {
	m.access.Lock()
	defer m.access.Unlock()
	return m.connections.Len()
}

func (m *ConnectionManager) CloseAll() {
	m.access.Lock()
	var closers []io.Closer
	for element := m.connections.Front(); element != nil; {
		nextElement := element.Next()
		closers = append(closers, element.Value)
		m.connections.Remove(element)
		element = nextElement
	}
	m.access.Unlock()
	for _, closer := range closers {
		common.Close(closer)
	}
}

func (m *ConnectionManager) TrackConn(conn net.Conn) net.Conn {
	tracked := &trackedConn{
		Conn:     conn,
		original: socketOriginalCloser(sync.OnceValue(conn.Close)),
		manager:  m,
	}
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		_ = closeManagedSocket(tracked)
		return tracked
	}
	tracked.element = m.connections.PushBack(tracked)
	m.access.Unlock()
	return tracked
}

func (m *ConnectionManager) TrackPacketConn(conn net.PacketConn) net.PacketConn {
	tracked := &trackedPacketConn{
		NetPacketConn: bufio.NewPacketConn(conn),
		original:      socketOriginalCloser(sync.OnceValue(conn.Close)),
		manager:       m,
	}
	m.access.Lock()
	if m.closed {
		m.access.Unlock()
		_ = closeManagedSocket(tracked)
		return tracked
	}
	tracked.element = m.connections.PushBack(tracked)
	m.access.Unlock()
	return tracked
}

func (m *ConnectionManager) NewConnection(ctx context.Context, this N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	m.newConnection(ctx, this, conn, metadata, onClose, nil, captureURLTestDialFailure(metadata.OutboundChain))
}

func (m *ConnectionManager) newConnection(ctx context.Context, this N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc, verifyProbe func(), health []func(context.Context)) {
	ctx, flow, taskDone, taskErr := m.reserveFlow(ctx, conn)
	if taskErr != nil {
		N.CloseOnHandshakeFailure(conn, onClose, taskErr)
		return
	}
	defer taskDone()
	ctx = adapter.WithContext(ctx, &metadata)
	var (
		remoteConn net.Conn
		err        error
	)
	dialDone, err := m.reserveDial(ctx, this, verifyProbe != nil)
	if err != nil {
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
		return
	}
	if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
		remoteConn, err = parallelDialer.DialParallelNetwork(ctx, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy, metadata.FallbackDelay)
	} else if len(metadata.DestinationAddresses) > 0 {
		remoteConn, err = N.DialSerial(ctx, this, N.NetworkTCP, metadata.Destination, metadata.DestinationAddresses)
	} else {
		remoteConn, err = this.DialContext(ctx, N.NetworkTCP, metadata.Destination)
	}
	dialDone()
	if err != nil {
		m.recordConnectionSetup(ctx, &metadata, err)
		if verifyProbe != nil &&
			!errors.Is(err, context.Canceled) &&
			!errors.Is(err, urltest.ErrProbeNotRun) &&
			!adapter.IsOutboundClosed(err) {
			// Final shutdown seals the manager before canceling its flows.
			m.access.Lock()
			live := !m.closed && ctx.Err() == nil
			m.access.Unlock()
			if live {
				verifyProbe()
			}
		}
		var remoteString string
		if len(metadata.DestinationAddresses) > 0 {
			remoteString = "[" + strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ",") + "]"
		} else {
			remoteString = metadata.Destination.String()
		}
		var dialerString string
		if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
			dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
		}
		err = E.Cause(err, "open connection to ", remoteString, dialerString)
		reportURLTestDialFailure(ctx, health, err)
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	// Wrap before the only publish: a late second publish would close the base
	// outside its shared close.
	base := remoteConn
	if metadata.TLSFragment || metadata.TLSRecordFragment {
		remoteConn = tf.NewConn(remoteConn, ctx, metadata.TLSFragment, metadata.TLSRecordFragment, metadata.TLSFragmentFallbackDelay)
	}
	if metadata.TLSSpoof != "" {
		spoofConn, spoofErr := tlsspoof.NewConn(remoteConn, metadata.TLSSpoofMethod, metadata.TLSSpoof)
		if spoofErr != nil {
			m.recordConnectionSetup(ctx, &metadata, spoofErr)
			spoofErr = E.Cause(spoofErr, "tls_spoof setup")
			remoteConn.Close()
			N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, spoofErr)
			m.logger.ErrorContext(ctx, spoofErr)
			return
		}
		remoteConn = spoofConn
	}
	if !flow.replace(1, remoteConn, base) {
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, net.ErrClosed)
		return
	}
	if verifyProbe != nil && ctx.Err() == nil {
		verifyProbe()
	}
	err = N.ReportConnHandshakeSuccess(conn, remoteConn)
	if err != nil {
		if !E.IsClosed(err) {
			m.recordConnectionSetup(ctx, &metadata, err)
		}
		err = E.Cause(err, "report handshake success")
		m.closer(ctx, remoteConn).Close()
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
		m.logger.ErrorContext(ctx, err)
		return
	}
	if !metadata.TLSFragment && !metadata.TLSRecordFragment && metadata.TLSSpoof == "" {
		var spliced bool
		spliced, err = m.spliceConnection(ctx, conn, remoteConn, onClose)
		if err != nil {
			m.recordConnectionSetup(ctx, &metadata, err)
			N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
			m.closer(ctx, remoteConn).Close()
			m.logger.ErrorContext(ctx, err)
			return
		}
		if spliced {
			m.recordConnectionSetup(ctx, &metadata, nil)
			anchorManagedFlow(ctx, this)
			return
		}
	}
	var done atomic.Bool
	if closed, _ := m.kickWriteHandshake(ctx, remoteConn, conn, false, true, &done, onClose, &metadata); closed {
		return
	}
	waitPayload := !sniff.Skip(&metadata) && !E.IsTimeout(metadata.SniffError)
	closed, sourceEOF := m.kickWriteHandshake(ctx, conn, remoteConn, waitPayload, false, &done, onClose, &metadata)
	if closed {
		return
	}
	reportSetup := m.recordOrDeferConnectionSetup(ctx, &metadata, remoteConn)
	if taskErr := m.runtimeTask(ctx, func(ctx context.Context) {
		if sourceEOF {
			m.finishConnectionCopy(ctx, conn, remoteConn, nil, false, &done, onClose)
		} else {
			m.connectionCopy(ctx, conn, remoteConn, false, &done, onClose, reportSetup)
		}
	}); taskErr != nil {
		_ = m.closer(ctx, remoteConn).Close()
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, taskErr)
		return
	}
	if taskErr := m.runtimeTask(ctx, func(ctx context.Context) {
		m.connectionCopy(ctx, remoteConn, conn, true, &done, onClose, nil)
	}); taskErr != nil {
		_ = m.closer(ctx, remoteConn).Close()
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, taskErr)
		return
	}
	anchorManagedFlow(ctx, this)
}

func (m *ConnectionManager) NewPacketConnection(ctx context.Context, this N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	m.newPacketConnection(ctx, this, conn, metadata, onClose, captureURLTestDialFailure(metadata.OutboundChain))
}

func (m *ConnectionManager) newPacketConnection(ctx context.Context, this N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc, health []func(context.Context)) {
	ctx, flow, taskDone, taskErr := m.reserveFlow(ctx, conn)
	if taskErr != nil {
		N.CloseOnHandshakeFailure(conn, onClose, taskErr)
		return
	}
	defer taskDone()
	ctx = adapter.WithContext(ctx, &metadata)
	var (
		remotePacketConn   net.PacketConn
		remoteConn         net.Conn
		destinationAddress netip.Addr
		err                error
	)
	dialDone, err := m.reserveDial(ctx, this, false)
	if err != nil {
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
		return
	}
	if metadata.UDPConnect {
		if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
			remoteConn, err = parallelDialer.DialParallelNetwork(ctx, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy, metadata.FallbackDelay)
		} else if len(metadata.DestinationAddresses) > 0 {
			remoteConn, err = N.DialSerial(ctx, this, N.NetworkUDP, metadata.Destination, metadata.DestinationAddresses)
		} else {
			remoteConn, err = this.DialContext(ctx, N.NetworkUDP, metadata.Destination)
		}
		dialDone()
		if err != nil {
			m.recordConnectionSetup(ctx, &metadata, err)
			var remoteString string
			if len(metadata.DestinationAddresses) > 0 {
				remoteString = "[" + strings.Join(common.Map(metadata.DestinationAddresses, netip.Addr.String), ",") + "]"
			} else {
				remoteString = metadata.Destination.String()
			}
			var dialerString string
			if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
				dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
			}
			err = E.Cause(err, "open packet connection to ", remoteString, dialerString)
			reportURLTestDialFailure(ctx, health, err)
			N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
			m.logger.ErrorContext(ctx, err)
			return
		}
		if !flow.replace(1, remoteConn, nil) {
			N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, net.ErrClosed)
			return
		}
		remotePacketConn = bufio.NewUnbindPacketConn(remoteConn)
		connRemoteAddr := M.AddrFromNet(remoteConn.RemoteAddr())
		if connRemoteAddr != metadata.Destination.Addr {
			destinationAddress = connRemoteAddr
		}
	} else {
		if parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {
			remotePacketConn, destinationAddress, err = parallelDialer.ListenSerialNetworkPacket(ctx, metadata.Destination, metadata.DestinationAddresses, metadata.NetworkStrategy)
		} else if len(metadata.DestinationAddresses) > 0 {
			remotePacketConn, destinationAddress, err = N.ListenSerial(ctx, this, metadata.Destination, metadata.DestinationAddresses)
		} else if packetDialer, withDestination := this.(dialer.PacketDialerWithDestination); withDestination {
			remotePacketConn, destinationAddress, err = packetDialer.ListenPacketWithDestination(ctx, metadata.Destination)
		} else {
			remotePacketConn, err = this.ListenPacket(ctx, metadata.Destination)
		}
		dialDone()
		if err != nil {
			m.recordConnectionSetup(ctx, &metadata, err)
			var dialerString string
			if outbound, isOutbound := this.(adapter.Outbound); isOutbound {
				dialerString = " using outbound/" + outbound.Type() + "[" + outbound.Tag() + "]"
			}
			err = E.Cause(err, "listen packet connection using ", dialerString)
			reportURLTestDialFailure(ctx, health, err)
			N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, err)
			m.logger.ErrorContext(ctx, err)
			return
		}
		if destinationAddress == metadata.Destination.Addr {
			destinationAddress = netip.Addr{}
		}
	}
	var remoteAdmitted bool
	if remoteConn != nil {
		remoteAdmitted = flow.wrap(1, remotePacketConn)
	} else {
		remoteAdmitted = flow.replace(1, remotePacketConn, nil)
	}
	if !remoteAdmitted {
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, net.ErrClosed)
		return
	}
	err = N.ReportPacketConnHandshakeSuccess(conn, remotePacketConn)
	if err != nil {
		if !E.IsClosed(err) {
			m.recordConnectionSetup(ctx, &metadata, err)
		}
		m.closer(ctx, conn).Close()
		m.closer(ctx, remotePacketConn).Close()
		m.logger.ErrorContext(ctx, "report handshake success: ", err)
		return
	}
	reportSetup := m.recordOrDeferConnectionSetup(ctx, &metadata, remotePacketConn)
	udpTimeout := packetTimeout(&metadata)
	var (
		spliceRemote any = remotePacketConn
		spliced      bool
	)
	if remoteConn != nil {
		spliceRemote = remoteConn
	}
	conn, spliced = m.splicePacketConnection(ctx, conn, spliceRemote, &metadata, destinationAddress, udpTimeout, onClose)
	if spliced {
		anchorManagedFlow(ctx, this)
		return
	}
	if destinationAddress.IsValid() {
		var originDestination M.Socksaddr
		if metadata.RouteOriginalDestination.IsValid() {
			originDestination = metadata.RouteOriginalDestination
		} else {
			originDestination = metadata.Destination
		}
		if natConn, loaded := common.Cast[bufio.NATPacketConn](conn); loaded {
			natConn.UpdateDestination(destinationAddress)
		} else {
			destination := M.SocksaddrFrom(destinationAddress, metadata.Destination.Port)
			if metadata.Destination != destination {
				if metadata.UDPDisableDomainUnmapping {
					remotePacketConn = bufio.NewUnidirectionalNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
				} else {
					remotePacketConn = bufio.NewNATPacketConn(bufio.NewPacketConn(remotePacketConn), destination, originDestination)
				}
			} else if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination != metadata.Destination {
				remotePacketConn = bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
			}
		}
	} else if metadata.RouteOriginalDestination.IsValid() && metadata.RouteOriginalDestination != metadata.Destination {
		remotePacketConn = bufio.NewDestinationNATPacketConn(bufio.NewPacketConn(remotePacketConn), metadata.Destination, metadata.RouteOriginalDestination)
	}
	if udpTimeout > 0 {
		ctx, conn = canceler.NewPacketConn(ctx, conn, udpTimeout)
	}
	var destination N.PacketConn = bufio.NewPacketConn(remotePacketConn)
	if shared, _ := ctx.Value(sharedSessionContextKey{}).(bool); shared {
		_, isDirect := this.(dialer.DirectDialer)
		_, isEndpoint := this.(adapter.Endpoint)
		destination = &sharedPacketConn{PacketConn: destination, ctx: ctx, logger: m.logger, unconnected: isDirect || isEndpoint}
	}
	localAdmitted := flow.wrap(0, conn)
	remoteAdmitted = flow.wrap(1, destination)
	if !localAdmitted || !remoteAdmitted {
		// conn may be a late wrapper; close the published local side instead.
		N.CloseOnHandshakeFailure(&flow.closers[0], onClose, net.ErrClosed)
		return
	}
	var done atomic.Bool
	if taskErr := m.runtimeTask(ctx, func(ctx context.Context) {
		m.packetConnectionCopy(ctx, conn, destination, false, &done, onClose, reportSetup)
	}); taskErr != nil {
		_ = m.closer(ctx, destination).Close()
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, taskErr)
		return
	}
	if taskErr := m.runtimeTask(ctx, func(ctx context.Context) { m.packetConnectionCopy(ctx, destination, conn, true, &done, onClose, nil) }); taskErr != nil {
		_ = m.closer(ctx, destination).Close()
		N.CloseOnHandshakeFailure(m.closer(ctx, conn), onClose, taskErr)
		return
	}
	anchorManagedFlow(ctx, this)
}

func (m *ConnectionManager) tracksConnectionSetup(ctx context.Context, metadata *adapter.InboundContext) bool {
	// The outbound chain is set by routing. Internal dialers and measurement
	// probes are outside the routed connection count.
	return m.trafficStats != nil && len(metadata.OutboundChain) > 0 && !urltest.IsScopedProbe(ctx)
}

func (m *ConnectionManager) recordConnectionSetup(ctx context.Context, metadata *adapter.InboundContext, err error) {
	if !m.tracksConnectionSetup(ctx, metadata) {
		return
	}
	if errors.Is(ctx.Err(), context.Canceled) || E.IsMulti(err, context.Canceled, net.ErrClosed, io.ErrClosedPipe) {
		return
	}
	m.trafficStats.RecordConnectionSetup(err == nil)
}

func (m *ConnectionManager) recordOrDeferConnectionSetup(ctx context.Context, metadata *adapter.InboundContext, destination any) func(error) {
	if !m.tracksConnectionSetup(ctx, metadata) {
		return nil
	}
	if outbound.ConnectionWriteSetupPending(destination) {
		return func(err error) { m.recordConnectionSetup(ctx, metadata, err) }
	}
	m.recordConnectionSetup(ctx, metadata, nil)
	return nil
}

func anchorManagedFlow(ctx context.Context, dialer N.Dialer) {
	outbound, ok := dialer.(adapter.Outbound)
	if !ok {
		return
	}
	switch outbound.Type() {
	case C.TypeDirect:
		// These carriers finish local DNS/routing before returning the
		// socket. Their continued I/O cannot choose a late-bound DNS server.
	case C.TypeSOCKS, C.TypeHTTP:
		if len(outbound.Dependencies()) != 0 {
			return
		}
	default:
		flow, ok := outbound.(interface{ RuntimeFlowUsesResourceClosure() bool })
		if !ok || !flow.RuntimeFlowUsesResourceClosure() {
			return
		}
	}
	anchorRuntimeFlow(ctx, outbound)
}

func captureURLTestDialFailure(chain []adapter.Outbound) []func(context.Context) {
	if len(chain) < 2 {
		return nil
	}
	leaf := chain[len(chain)-1].Tag()
	var checks []func(context.Context)
	for _, outbound := range slices.Backward(chain[:len(chain)-1]) {
		if auto, ok := outbound.(interface {
			CaptureDialFailure(string) func(context.Context)
		}); ok {
			if check := auto.CaptureDialFailure(leaf); check != nil {
				checks = append(checks, check)
			}
		}
	}
	return checks
}

func reportURLTestDialFailure(ctx context.Context, checks []func(context.Context), err error) {
	if E.IsClosedOrCanceled(err) {
		return
	}
	for _, check := range checks {
		check(ctx)
	}
}

func (m *ConnectionManager) connectionCopy(ctx context.Context, source net.Conn, destination net.Conn, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc, reportSetup func(error)) {
	var writer io.Writer = destination
	if reportSetup != nil {
		writer = &streamSetupWriter{ExtendedWriter: bufio.NewExtendedWriter(destination), firstWriteSetup: firstWriteSetup{report: reportSetup}}
	}
	_, err := bufio.CopyWithIncreateBuffer(writer, source, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize)
	m.finishConnectionCopy(ctx, source, destination, err, direction, done, onClose)
}

func (m *ConnectionManager) finishConnectionCopy(ctx context.Context, source net.Conn, destination net.Conn, err error, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	if err != nil {
		common.Close(m.closer(ctx, source), m.closer(ctx, destination))
	} else {
		destinationWriter, _ := N.UnwrapCountWriter(destination, nil)
		duplexDst, isDuplex := N.UnwrapWriter(destinationWriter).(N.WriteCloser)
		if isDuplex {
			err = duplexDst.CloseWrite()
			if err != nil {
				common.Close(m.closer(ctx, source), m.closer(ctx, destination))
			}
		} else {
			m.closer(ctx, destination).Close()
		}
	}
	if done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
		common.Close(m.closer(ctx, source), m.closer(ctx, destination))
	}
	if !direction {
		if err == nil {
			m.logger.DebugContext(ctx, "connection upload finished")
		} else if !E.IsClosedOrCanceled(err) {
			m.logger.ErrorContext(ctx, "connection upload closed: ", err)
		} else {
			m.logger.TraceContext(ctx, "connection upload closed")
		}
	} else {
		if err == nil {
			m.logger.DebugContext(ctx, "connection download finished")
		} else if !E.IsClosedOrCanceled(err) {
			m.logger.ErrorContext(ctx, "connection download closed: ", err)
		} else {
			m.logger.TraceContext(ctx, "connection download closed")
		}
	}
}

func (m *ConnectionManager) kickWriteHandshake(ctx context.Context, source net.Conn, destination net.Conn, waitPayload bool, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc, metadata *adapter.InboundContext) (bool, bool) {
	if !N.NeedHandshakeForWrite(destination) {
		return false, false
	}
	sourceReader, readCounters := N.UnwrapCountReader(source, nil)
	destinationWriter, writeCounters := N.UnwrapCountWriter(destination, nil)
	var (
		payload    *buf.Buffer
		sourceEOF  bool
		readFailed bool
		err        error
	)
	if cachedReader, ok := sourceReader.(N.CachedReader); ok {
		payload = cachedReader.ReadCached()
	}
	if payload == nil && waitPayload && source.SetReadDeadline(time.Now().Add(C.ReadPayloadTimeout)) == nil {
		sourceReader, readCounters = N.UnwrapCountReader(source, nil)
		payload = buf.NewPacket()
		_, err = payload.ReadOnceFrom(sourceReader)
		_ = source.SetReadDeadline(time.Time{})
		if errors.Is(err, io.EOF) {
			sourceEOF = true
			err = nil
		} else if E.IsTimeout(err) {
			err = nil
		} else if err != nil {
			readFailed = true
			err = E.Cause(err, "read payload")
		}
		if err != nil || payload.IsEmpty() {
			payload.Release()
			payload = nil
		}
	}
	switch {
	case err != nil:
	case payload != nil:
		dataLen := payload.Len()
		_, err = destinationWriter.Write(payload.Bytes())
		payload.Release()
		if err == nil {
			for _, counter := range readCounters {
				counter(int64(dataLen))
			}
			for _, counter := range writeCounters {
				counter(int64(dataLen))
			}
			return false, sourceEOF
		}
	default:
		_ = destination.SetWriteDeadline(time.Now().Add(C.ReadPayloadTimeout))
		_, err = destinationWriter.Write(nil)
		_ = destination.SetWriteDeadline(time.Time{})
		if err == nil || E.IsMulti(err, os.ErrInvalid, context.DeadlineExceeded, io.EOF) || E.IsTimeout(err) {
			return false, sourceEOF
		}
	}
	if !E.IsClosed(err) || !direction && !readFailed {
		m.recordConnectionSetup(ctx, metadata, err)
	}
	if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(m.closer(ctx, source), m.closer(ctx, destination))
	if !direction {
		m.logger.ErrorContext(ctx, "connection upload handshake: ", err)
	} else {
		m.logger.ErrorContext(ctx, "connection download handshake: ", err)
	}
	return true, false
}

// The copy handshake upgrade drops these upload-only writers after the first
// real write. Empty TCP writes are only probes and don't complete setup.
type firstWriteSetup struct {
	report func(error)
}

func (w *firstWriteSetup) WriterReplaceable() bool     { return w.report == nil }
func (w *firstWriteSetup) NeedHandshakeForWrite() bool { return w.report != nil }

func (w *firstWriteSetup) afterWrite(err error) {
	if w.report != nil {
		w.report(err)
		w.report = nil
	}
}

type streamSetupWriter struct {
	N.ExtendedWriter
	firstWriteSetup
}

func (w *streamSetupWriter) Upstream() any { return w.ExtendedWriter }

func (w *streamSetupWriter) Write(data []byte) (int, error) {
	n, err := w.ExtendedWriter.Write(data)
	if len(data) > 0 {
		w.afterWrite(err)
	}
	return n, err
}

func (w *streamSetupWriter) WriteBuffer(buffer *buf.Buffer) error {
	nonempty := !buffer.IsEmpty()
	err := w.ExtendedWriter.WriteBuffer(buffer)
	if nonempty {
		w.afterWrite(err)
	}
	return err
}

type packetSetupWriter struct {
	N.PacketWriter
	firstWriteSetup
}

func (w *packetSetupWriter) Upstream() any { return w.PacketWriter }

func (w *packetSetupWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := w.PacketWriter.WritePacket(buffer, destination)
	w.afterWrite(err)
	return err
}

func (m *ConnectionManager) packetConnectionCopy(ctx context.Context, source N.PacketConn, destination N.PacketConn, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc, reportSetup func(error)) {
	var writer N.PacketWriter = destination
	if reportSetup != nil {
		writer = &packetSetupWriter{PacketWriter: destination, firstWriteSetup: firstWriteSetup{report: reportSetup}}
	}
	_, err := bufio.CopyPacket(writer, source)
	if !direction {
		if err == nil {
			m.logger.DebugContext(ctx, "packet upload finished")
		} else if E.IsClosedOrCanceled(err) {
			m.logger.TraceContext(ctx, "packet upload closed")
		} else {
			m.logger.DebugContext(ctx, "packet upload closed: ", err)
		}
	} else {
		if err == nil {
			m.logger.DebugContext(ctx, "packet download finished")
		} else if E.IsClosedOrCanceled(err) {
			m.logger.TraceContext(ctx, "packet download closed")
		} else {
			m.logger.DebugContext(ctx, "packet download closed: ", err)
		}
	}
	if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(m.closer(ctx, source), m.closer(ctx, destination))
}

// targetErrors concern one target of an unconnected socket. Windows reports
// WSAEACCES, EINVAL, EAFNOSUPPORT, EADDRNOTAVAIL, ENETUNREACH, ECONNREFUSED,
// EHOSTDOWN and EHOSTUNREACH by number, which no other system uses.
var targetErrors = []error{
	syscall.EACCES, syscall.EPERM, syscall.EINVAL, syscall.EAFNOSUPPORT, syscall.EADDRNOTAVAIL, syscall.ENETUNREACH, syscall.ECONNREFUSED, syscall.EHOSTDOWN, syscall.EHOSTUNREACH,
	syscall.Errno(10013), syscall.Errno(10022), syscall.Errno(10047), syscall.Errno(10049), syscall.Errno(10051), syscall.Errno(10061), syscall.Errno(10064), syscall.Errno(10065),
}

// sharedPacketConn drops a packet that only its own target cannot receive, so
// that the other targets keep the socket. Only the upload copy writes to it.
type sharedPacketConn struct {
	N.PacketConn
	ctx         context.Context
	logger      logger.ContextLogger
	unconnected bool
}

func (c *sharedPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := c.PacketConn.WritePacket(buffer, destination)
	if err == nil {
		return nil
	}
	// An oversized packet or a full send queue says nothing about the socket.
	if !E.IsMulti(err, syscall.EMSGSIZE, syscall.ENOBUFS, syscall.Errno(10040), syscall.Errno(10055)) &&
		(!c.unconnected || !E.IsMulti(err, targetErrors...)) {
		return err
	}
	c.logger.DebugContext(c.ctx, "dropped packet to ", destination, ": ", err)
	return nil
}

// Reads may bypass this wrapper, writes may not.
func (c *sharedPacketConn) Upstream() any           { return c.PacketConn }
func (c *sharedPacketConn) ReaderReplaceable() bool { return true }

// All physical closes, including the original returned to a TUN splice, share
// one result and join the same call. OnceValue also replays a panic: a failed
// close must not become a false successful completion on a later observer.
type socketOriginalCloser func() error

func (c socketOriginalCloser) Close() error { return c() }

type socketOwner struct {
	access   sync.Mutex
	original io.Closer
	owner    io.Closer
	closed   bool
}

func (o *socketOwner) Attach(closer io.Closer) (io.Closer, bool) {
	o.access.Lock()
	defer o.access.Unlock()
	if o.closed || o.owner != nil {
		return nil, false
	}
	o.owner = closer
	return o.original, true
}

func (o *socketOwner) detach() bool {
	o.access.Lock()
	defer o.access.Unlock()
	o.owner = nil
	return o.closed
}

func (o *socketOwner) close() bool {
	o.access.Lock()
	o.closed = true
	owner := o.owner
	o.access.Unlock()
	if owner == nil {
		return false
	}
	owner.Close()
	return true
}

type trackedConn struct {
	net.Conn
	socketOwner
	manager *ConnectionManager
	element *list.Element[io.Closer]
}

func (c *trackedConn) SyscallConn() (syscall.RawConn, error) {
	syscallConn, isSyscallConn := c.Conn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	return syscallConn.SyscallConn()
}

func (c *trackedConn) Detach() {
	if c.socketOwner.detach() {
		c.original.Close()
	}
}

func (c *trackedConn) Close() error {
	c.manager.access.Lock()
	if c.element != nil {
		c.manager.connections.Remove(c.element)
		c.element = nil
	}
	c.manager.access.Unlock()
	if c.socketOwner.close() {
		return nil
	}
	return c.original.Close()
}

func (c *trackedConn) Upstream() any {
	return c.Conn
}

func (c *trackedConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedConn) WriterReplaceable() bool {
	return true
}

type trackedPacketConn struct {
	N.NetPacketConn
	socketOwner
	manager *ConnectionManager
	element *list.Element[io.Closer]
}

func (c *trackedPacketConn) SyscallConn() (syscall.RawConn, error) {
	syscallConn, isSyscallConn := c.NetPacketConn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	return syscallConn.SyscallConn()
}

func (c *trackedPacketConn) Detach() {
	if c.socketOwner.detach() {
		c.original.Close()
	}
}

func (c *trackedPacketConn) Close() error {
	c.manager.access.Lock()
	if c.element != nil {
		c.manager.connections.Remove(c.element)
		c.element = nil
	}
	c.manager.access.Unlock()
	if c.socketOwner.close() {
		return nil
	}
	return c.original.Close()
}

func (c *trackedPacketConn) Upstream() any {
	return c.NetPacketConn
}

func (c *trackedPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedPacketConn) WriterReplaceable() bool {
	return true
}

var (
	_ tun.SpliceSocket = (*trackedConn)(nil)
	_ tun.SpliceSocket = (*trackedPacketConn)(nil)
)

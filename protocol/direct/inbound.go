package direct

import (
	"context"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/runtimeingress"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat2"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.DirectInboundOptions](registry, C.TypeDirect, NewInbound)
}

type Inbound struct {
	runtime *runtimeingress.Binding
	inbound.Adapter
	ctx                 context.Context
	router              adapter.ConnectionRouterEx
	logger              log.ContextLogger
	listener            *listener.Listener
	udpNat              *udpnat.Service
	networkCanary       bool
	overrideDestination M.Socksaddr
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DirectInboundOptions) (adapter.Inbound, error) {
	inbound := &Inbound{
		networkCanary: isNetworkCanary(tag, options),
		Adapter:       inbound.NewAdapter(C.TypeDirect, tag),
		ctx:           ctx,
		router:        router,
		logger:        logger,
	}

	options.UDPFragmentDefault = true
	runtime, finishRuntimeConstruction, runtimeErr := runtimeingress.NewBinding(ctx, func() error { return inbound.closeRuntimeProtocol() })
	defer finishRuntimeConstruction()
	if runtimeErr != nil {
		return nil, runtimeErr
	}
	inbound.runtime = runtime
	if runtime != nil {
		logger = runtime.WrapLogger(logger)
		inbound.logger = logger
	}
	inbound.overrideDestination = M.ParseSocksaddrHostPort(options.OverrideAddress, options.OverridePort)
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	inbound.udpNat = udpnat.New(inbound, inbound.preparePacketConnection, udpTimeout, inbound.runtime != nil)
	inbound.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           options.Network.Build(),
		Listen:            options.ListenOptions,
		ConnectionHandler: inbound,
		PacketHandler:     inbound,
	})
	return inbound, nil
}

// A reused tag alone does not identify the App's UDP loopback canary.
func isNetworkCanary(tag string, options option.DirectInboundOptions) bool {
	if tag != C.NetworkCanaryInbound || options.Network != N.NetworkUDP ||
		options.Listen == nil || netip.Addr(*options.Listen) != netip.AddrFrom4([4]byte{127, 0, 0, 1}) ||
		options.ListenPort == 0 {
		return false
	}
	options.Network, options.Listen, options.ListenPort = "", nil, 0
	return options == (option.DirectInboundOptions{})
}

func (i *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if i.runtime != nil {
		return i.PrepareRuntime(stage, scope)
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	err := i.listener.Start()
	if err != nil {
		return err
	}
	scope.Add(i.listener.Close)
	return nil
}

func (i *Inbound) InterfaceUpdated(ctx context.Context) {
	if i.runtime != nil {
		leave, err := i.runtime.Acquire()
		if err != nil {
			return
		}
		defer leave()
	}
	i.udpNat.Purge()
}

func (i *Inbound) NewPacket(buffer *buf.Buffer, source M.Socksaddr) {
	i.udpNat.NewPacket([][]byte{buffer.Bytes()}, source, i.listener.UDPAddr(), nil)
}

func (i *Inbound) NewPacketBatch(buffers []*buf.Buffer, sources []M.Socksaddr) {
	i.udpNat.NewPacketBatch(buffers, sources, i.listener.UDPAddr(), nil)
}

// The host is either an IP or a domain. Replace both fields together so an
// address-only override retains the original port without losing the domain.
func (i *Inbound) destinationFor(original M.Socksaddr) (M.Socksaddr, bool) {
	override := i.overrideDestination
	if override == (M.Socksaddr{}) {
		return original, false
	}
	if override.Addr.IsValid() || override.Fqdn != "" {
		original.Addr, original.Fqdn = override.Addr, override.Fqdn
	}
	if override.Port != 0 {
		original.Port = override.Port
	}
	return original, true
}

func (i *Inbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx, release, err := i.runtime.EnterRuntimeIngress(ctx)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	defer release()
	metadata.Inbound = i.Tag()
	metadata.InboundType = i.Type()
	destination, overridden := i.destinationFor(metadata.OriginDestination)
	metadata.Destination = destination
	if overridden {
		i.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	}
	i.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (i *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, origin M.Socksaddr, onClose N.CloseHandlerFunc) {
	if prepared, ok := ctx.Value(runtimePacketKey{}).(*runtimePacketInvocation); ok {
		defer prepared.releaseInvocation()
		conn = prepared.wrap(conn)
		originalClose := onClose
		onClose = N.OnceClose(func(err error) {
			_ = conn.Close()
			if originalClose != nil {
				originalClose(err)
			}
		})
	}
	ctx, release, err := i.runtime.EnterRuntimeIngress(ctx)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	defer release()
	i.logger.InfoContext(ctx, "inbound packet connection from ", source)
	var metadata adapter.InboundContext
	metadata.NetworkCanary = i.networkCanary && source.Addr.IsLoopback()
	metadata.Inbound = i.Tag()
	metadata.InboundType = i.Type()
	//nolint:staticcheck
	metadata.InboundDetour = i.listener.ListenOptions().Detour
	//nolint:staticcheck
	metadata.Source = source
	metadata.OriginDestination = origin
	destination, overridden := i.destinationFor(origin)
	i.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	metadata.Destination = destination
	if overridden {
		conn = bufio.NewDestinationNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, destination)
	}
	i.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (i *Inbound) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	if i.runtime != nil {
		return i.prepareRuntimePacketConnection(source, userData)
	}
	return true, log.ContextWithNewID(i.ctx), &directPacketWriter{i.listener.PacketWriter(), source}, nil
}

type directPacketWriter struct {
	writer N.PacketWriter
	source M.Socksaddr
}

func (w *directPacketWriter) WritePacket(buffer *buf.Buffer, addr M.Socksaddr) error {
	return w.writer.WritePacket(buffer, w.source)
}

func (w *directPacketWriter) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(w.writer)
	if !created {
		return nil, false
	}
	return &directPacketBatchWriter{
		writer: writer,
		source: w.source,
	}, true
}

type directPacketBatchWriter struct {
	writer N.PacketBatchWriter
	source M.Socksaddr
}

func (w *directPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	sources := make([]M.Socksaddr, len(destinations))
	for index := range sources {
		sources[index] = w.source
	}
	return w.writer.WritePacketBatch(buffers, sources)
}

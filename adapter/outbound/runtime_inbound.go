package outbound

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type runtimeInboundHandshake struct {
	physical       any
	ctx            context.Context
	fence          *RuntimeIOFence
	readHandshake  bool
	writeHandshake bool
}

func (h *runtimeInboundHandshake) call(callback func() error) error {
	_, release, err := adapter.AcquireRuntimeOperation(h.ctx, nil)
	if err != nil {
		return err
	}
	defer release()
	leave, err := h.fence.Acquire()
	if err != nil {
		return err
	}
	defer leave()
	return callback()
}

func (h *runtimeInboundHandshake) HandshakeSuccess() error {
	return h.call(func() error {
		if value, ok := h.physical.(interface{ HandshakeSuccess() error }); ok {
			return value.HandshakeSuccess()
		}
		return nil
	})
}

func (h *runtimeInboundHandshake) HandshakeFailure(err error) error {
	return h.call(func() error {
		if value, ok := h.physical.(interface{ HandshakeFailure(error) error }); ok {
			return value.HandshakeFailure(err)
		}
		return nil
	})
}
func (h *runtimeInboundHandshake) NeedHandshakeForRead() bool  { return h.readHandshake }
func (h *runtimeInboundHandshake) NeedHandshakeForWrite() bool { return h.writeHandshake }
func runtimeHandshake(physical any, ctx context.Context, fence *RuntimeIOFence) *runtimeInboundHandshake {
	h := &runtimeInboundHandshake{physical: physical, ctx: ctx, fence: fence}
	if value, ok := physical.(interface{ NeedHandshakeForRead() bool }); ok {
		h.readHandshake = value.NeedHandshakeForRead()
	}
	if value, ok := physical.(interface{ NeedHandshakeForWrite() bool }); ok {
		h.writeHandshake = value.NeedHandshakeForWrite()
	}
	return h
}

type (
	runtimeInboundConn struct {
		net.Conn
		*runtimeInboundHandshake
	}
	runtimeInboundPacket struct {
		N.PacketConn
		*runtimeInboundHandshake
	}
)

// WrapRuntimeInboundConn retains source for the lifetime of a flow that an
// endpoint accepted from its tunnel, beyond the callback that delivered it.
func WrapRuntimeInboundConn(ctx context.Context, source adapter.RuntimeResourceSource, conn net.Conn, onClose N.CloseHandlerFunc) (context.Context, net.Conn, N.CloseHandlerFunc, error) {
	owned, release, err := adapter.AcquireRuntimeOperation(ctx, source)
	if err != nil {
		return ctx, conn, onClose, err
	}
	physical, fence := WrapRuntimeOwnedConn(conn)
	wrapped := &runtimeInboundConn{Conn: WrapRuntimeConn(owned, release, physical), runtimeInboundHandshake: runtimeHandshake(conn, owned, fence)}
	return owned, wrapped, N.OnceClose(func(err error) {
		_ = wrapped.Close()
		if onClose != nil {
			onClose(err)
		}
	}), nil
}

func WrapRuntimeInboundPacketConn(ctx context.Context, source adapter.RuntimeResourceSource, conn N.PacketConn, onClose N.CloseHandlerFunc) (context.Context, N.PacketConn, N.CloseHandlerFunc, error) {
	owned, release, err := adapter.AcquireRuntimeOperation(ctx, source)
	if err != nil {
		return ctx, conn, onClose, err
	}
	physical, fence := WrapRuntimeOwnedPacketConn(bufio.NewNetPacketConn(conn))
	wrapped := &runtimeInboundPacket{PacketConn: bufio.NewPacketConn(WrapRuntimePacketConn(owned, release, physical)), runtimeInboundHandshake: runtimeHandshake(conn, owned, fence)}
	return owned, wrapped, N.OnceClose(func(err error) {
		_ = wrapped.Close()
		if onClose != nil {
			onClose(err)
		}
	}), nil
}

package listener

import (
	"bufio"
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat2"
	"github.com/sagernet/sing/protocol/socks"
)

func (l *Listener) HandleSOCKS(ctx context.Context, conn net.Conn, reader *bufio.Reader, authenticator *auth.Authenticator, handler socks.HandlerEx, timeout time.Duration, source M.Socksaddr, onClose N.CloseHandlerFunc) error {
	packets := NewSOCKSPacketListener(l.ListenPacket)
	relay := &socksHandler{handler, l, timeout}
	return packets.Finish(socks.HandleConnectionEx(ctx, conn, reader, authenticator, relay, packets, timeout, source, onClose))
}

type socksHandler struct {
	socks.HandlerEx
	listener *Listener
	timeout  time.Duration
}

func (h *socksHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	// Keep the control socket in its original invocation. Admit new targets
	// through the same listener, without inheriting the control close waiter.
	base := h.listener.ctx
	if user, ok := auth.UserFromContext[string](ctx); ok {
		base = auth.ContextWithUser(base, user)
	}
	writer := struct{ N.PacketWriter }{conn}
	sessions := udpnat.NewAssociation(h.HandlerEx, func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		if h.listener.runtime == nil {
			return true, log.ContextWithNewID(base), writer, nil
		}
		owned, release, err := h.listener.runtime.gateway.Acquire(base)
		if err != nil {
			return false, nil, nil, nil
		}
		return true, log.ContextWithNewID(owned), writer, func(error) { release() }
	}, h.timeout, conn.LocalAddr())
	buffer := buf.NewPacket()
	defer buffer.Release()
	for {
		buffer.Reset()
		destination, err := conn.ReadPacket(buffer)
		if err != nil {
			sessions.Purge()
			_ = conn.Close()
			if onClose != nil {
				onClose(err)
			}
			return
		}
		sessions.NewPacket([][]byte{buffer.Bytes()}, source, destination, nil)
	}
}

// SOCKSPacketListener owns the single new UDP carrier during one SOCKS
// handshake. The pinned SOCKS helper does not close it when writing the
// association response fails. Finish must be called with that helper's result;
// nil transfers ownership, an error rolls back only this allocation.
type SOCKSPacketListener struct {
	listen    func(net.ListenConfig, context.Context, string, string) (net.PacketConn, error)
	packet    *socksPacketConn
	attempted bool
	finished  bool
}

func NewSOCKSPacketListener(listen func(net.ListenConfig, context.Context, string, string) (net.PacketConn, error)) *SOCKSPacketListener {
	return &SOCKSPacketListener{listen: listen}
}

// ListenPacket is called synchronously by HandleConnectionEx, at most once.
// The returned carrier may subsequently be closed from its control goroutine.
func (l *SOCKSPacketListener) ListenPacket(config net.ListenConfig, ctx context.Context, network string, address string) (net.PacketConn, error) {
	if l.attempted || l.finished {
		return nil, errors.New("SOCKS handshake cannot allocate another UDP carrier")
	}
	l.attempted = true
	conn, err := l.listen(config, ctx, network, address)
	if err != nil {
		if conn != nil {
			err = errors.Join(err, conn.Close())
		}
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("SOCKS UDP listener returned no carrier")
	}
	l.packet = &socksPacketConn{PacketConn: conn}
	return l.packet, nil
}

func (l *SOCKSPacketListener) Finish(err error) error {
	if l.finished {
		return err
	}
	l.finished = true
	if err != nil && l.packet != nil {
		return errors.Join(err, l.packet.Close())
	}
	return err
}

type socksPacketConn struct {
	net.PacketConn
	closeOnce sync.Once
	closeErr  error
}

// Do not expose Upstream: all protocol and rollback closes must pass through
// the same exact-once boundary, including the concurrent TCP-control closer.
func (c *socksPacketConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.PacketConn.Close() })
	return c.closeErr
}

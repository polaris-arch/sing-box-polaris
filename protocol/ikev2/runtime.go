package ikev2

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *ClientEndpoint) activePhysical() *ClientEndpoint {
	if restored := c.RestoredPhysical(); restored != nil {
		return restored.(*ClientEndpoint)
	}
	return c
}

// WaitHandoff proves the tunnel before publication or restoration.
func (c *ClientEndpoint) WaitHandoff(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	if c.onDemand {
		c.client.Resume()
	}
	return c.client.WaitReady(ctx)
}

func (c *ClientEndpoint) Connected() bool { return c.client.Ready() }

func (c *ClientEndpoint) RuntimeRestorePhysical(ctx context.Context) error {
	defer c.notifyStatusUpdated()
	return c.RuntimeClient.RuntimeRestorePhysical(ctx)
}

// The carrier fence hides the socket; without its descriptor sing-ikev2 falls
// back to one system call per packet and reports no local address. A detour
// must stay hidden: its descriptor bypasses the proxy protocol.
type directDialer struct {
	N.Dialer
	localAddress *atomic.Pointer[netip.AddrPort]
}

func (d directDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	localAddress := M.SocksaddrFromNet(conn.LocalAddr()).Unwrap().AddrPort()
	d.localAddress.Store(&localAddress)
	return &batchConn{conn}, nil
}

type batchConn struct{ net.Conn }

func (c *batchConn) SyscallConn() (syscall.RawConn, error) {
	return outbound.RuntimeSyscallConn(c.Conn)
}

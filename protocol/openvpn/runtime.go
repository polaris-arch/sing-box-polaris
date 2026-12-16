package openvpn

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter/endpoint"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *ClientEndpoint) activePhysical() *ClientEndpoint {
	if restored := c.RestoredPhysical(); restored != nil {
		return restored.(*ClientEndpoint)
	}
	return c
}

// A candidate is not published once every server has failed a session. A
// published endpoint and a restoration keep retrying them.
func (c *ClientEndpoint) RuntimeWaitHandoff(ctx context.Context) error {
	active := c.activePhysical()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		select {
		case <-active.remotesExhausted:
			cancel(E.New("every server failed before the candidate was ready"))
		case <-ctx.Done():
		}
	}()
	err := active.WaitHandoff(ctx)
	if err != nil && ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}

func (c *ClientEndpoint) Connected() bool { return c.client.Ready() }

func (c *ClientEndpoint) RuntimeRestorePhysical(ctx context.Context) error {
	err := c.RuntimeClient.RuntimeRestorePhysical(ctx)
	if err == nil {
		c.notifyStatusUpdated()
	}
	return err
}

// The socket must be tuned before its carrier fence hides the descriptor.
type tunedDialer struct{ N.Dialer }

func (d tunedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err == nil && N.NetworkName(network) == N.NetworkUDP {
		tuneOpenVPNUDPSocket(conn)
	}
	return conn, err
}

var _ endpoint.RuntimePreparedEndpoint = (*ClientEndpoint)(nil)

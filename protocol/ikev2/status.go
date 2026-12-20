package ikev2

import (
	"context"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
)

var _ adapter.IKEv2Endpoint = (*ClientEndpoint)(nil)

func (c *ClientEndpoint) IKEv2Status() adapter.IKEv2Status {
	c = c.activePhysical()
	leave, err := c.Acquire()
	if err != nil {
		return adapter.IKEv2Status{}
	}
	defer leave()
	var status adapter.IKEv2Status
	clientStatus := c.client.Status()
	if clientStatus.TerminalError != nil {
		status.Error = clientStatus.TerminalError.Error()
	}
	if clientStatus.LastError != nil {
		status.LastError = clientStatus.LastError.Error()
	}
	switch {
	case status.Error != "":
		status.State = adapter.IKEv2StateError
	case clientStatus.Ready:
		status.State = adapter.IKEv2StateConnected
		status.TunnelInfo = &adapter.IKEv2TunnelInfo{
			Server:        c.server,
			Transport:     string(clientStatus.Transport),
			LocalAddress:  clientStatus.LocalAddress,
			RemoteAddress: clientStatus.RemoteAddress,
			IPv4: common.Filter(clientStatus.Configuration.Addresses, func(address netip.Prefix) bool {
				return address.Addr().Is4()
			}),
			IPv6: common.Filter(clientStatus.Configuration.Addresses, func(address netip.Prefix) bool {
				return address.Addr().Is6()
			}),
			DNS:            slices.Clone(clientStatus.Configuration.DNS),
			MTU:            clientStatus.Configuration.MTU,
			ConnectedSince: clientStatus.EstablishedAt,
		}
		if localAddress := c.localAddress.Load(); localAddress != nil {
			status.TunnelInfo.LocalAddress = *localAddress
		}
	default:
		status.State = adapter.IKEv2StateConnecting
	}
	return status
}

func (c *ClientEndpoint) StatusUpdated() <-chan struct{} {
	c.statusAccess.Lock()
	defer c.statusAccess.Unlock()
	return c.statusUpdated
}

func (c *ClientEndpoint) notifyStatusUpdated() {
	c.statusAccess.Lock()
	close(c.statusUpdated)
	c.statusUpdated = make(chan struct{})
	c.statusAccess.Unlock()
	if c.logical != nil {
		c.logical.notifyStatusUpdated()
	}
}

// Subscribers of the published endpoint outlive the client that a runtime
// handoff replaces.
func (c *ClientEndpoint) watchStatus(ctx context.Context) {
	for {
		statusUpdated := c.client.StatusUpdated()
		c.notifyStatusUpdated()
		c.CloseReplaced()
		select {
		case <-ctx.Done():
			return
		case <-statusUpdated:
		}
	}
}

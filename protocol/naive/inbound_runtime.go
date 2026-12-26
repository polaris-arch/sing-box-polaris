package naive

import (
	"errors"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

var _ inbound.RuntimePreparedInbound = (*Inbound)(nil)

func (n *Inbound) RuntimeValidate() error {
	if n.runtime == nil {
		return errors.New("inbound lacks staged runtime binding")
	}
	select {
	case <-n.runtime.Failed():
		return errors.New("inbound lifecycle has failed")
	default:
	}
	if err := n.listener.ValidateRuntime(); err != nil {
		return err
	}
	if common.Contains(n.network, N.NetworkUDP) && PrepareRuntimeHTTP3ListenerFunc == nil {
		return errors.New("naive HTTP3 lacks compiled staged adapter")
	}
	return tls.ValidateRuntimeServer(n.tlsConfig)
}

func (n *Inbound) RuntimeListeners() []*listener.Listener { return []*listener.Listener{n.listener} }

func (n *Inbound) PrepareRuntime(stage adapter.StartStage, _ *adapter.Scope) error {
	if err := n.RuntimeValidate(); err != nil {
		return err
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	return n.runtime.Prepare(func() error {
		if n.tlsConfig != nil {
			if err := n.tlsConfig.Start(); err != nil {
				return err
			}
		}
		if n.runtimeTCP != nil {
			if err := n.runtimeTCP.prepare(); err != nil {
				return err
			}
		}
		if common.Contains(n.network, N.NetworkUDP) {
			server, err := PrepareRuntimeHTTP3ListenerFunc(n.ctx, n.logger, n.listener, n, n.tlsConfig, n.options)
			if err != nil {
				return err
			}
			n.http3Server = server
		}
		return nil
	})
}

func (n *Inbound) closeRuntimeProtocol() error {
	var err error
	if n.runtimeTCP != nil {
		err = n.runtimeTCP.Close()
	}
	if n.http3Server != nil {
		err = errors.Join(err, n.http3Server.Close())
	}
	if err != nil {
		return fmt.Errorf("naive ingress cleanup incomplete: %v", err)
	}
	return nil
}

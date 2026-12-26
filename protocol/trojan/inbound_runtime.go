package trojan

import (
	"errors"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/transport/v2ray"
)

var _ inbound.RuntimePreparedInbound = (*Inbound)(nil)

func (h *Inbound) RuntimeValidate() error {
	if h.runtime == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	if err := h.listener.ValidateRuntime(); err != nil {
		return err
	}
	if err := tls.ValidateRuntimeServer(h.tlsConfig); err != nil {
		return err
	}
	if h.transport != nil {
		if err := v2ray.ValidateRuntimeServer(h.transport); err != nil {
			return err
		}
	}
	return nil
}

func (h *Inbound) RuntimeListeners() []*listener.Listener { return []*listener.Listener{h.listener} }

func (h *Inbound) PrepareRuntime(stage adapter.StartStage, _ *adapter.Scope) error {
	if err := h.RuntimeValidate(); err != nil {
		return err
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	return h.runtime.Prepare(func() error {
		if h.tlsConfig != nil {
			if err := h.tlsConfig.Start(); err != nil {
				return err
			}
		}
		if h.transport != nil {
			return v2ray.PrepareRuntimeServer(h.runtime.Context(), h.transport, h.listener)
		}
		return nil
	})
}

func (h *Inbound) closeRuntimeProtocol() error {
	return nil
}

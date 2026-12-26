package hysteria2

import (
	"errors"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	qtls "github.com/sagernet/sing-quic"
)

var _ inbound.RuntimePreparedInbound = (*Inbound)(nil)

func (h *Inbound) RuntimeValidate() error {
	if h.runtime == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	select {
	case <-h.runtime.Failed():
		return errors.New("inbound lifecycle has failed")
	default:
	}
	if !qtls.RuntimeServerSupported() {
		return errors.New("sing-quic lacks exact server task ownership hooks")
	}
	if h.realmEnabled {
		return errors.New("Hysteria2 Realm requires coordinated remote activation and joined punch/control workers")
	}
	if err := h.listener.ValidateRuntime(); err != nil {
		return err
	}
	if h.protocolTLS == nil {
		return errors.New("missing private QUIC binding")
	}
	return h.protocolTLS.RuntimeValidate()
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
		if err := h.tlsConfig.Start(); err != nil {
			return err
		}
		packet, err := h.listener.PrepareRuntimePacketTransport()
		if err != nil {
			return err
		}
		if err = h.service.Start(packet); err != nil {
			return err
		}
		return h.protocolTLS.WaitReady()
	})
}

func (h *Inbound) closeRuntimeProtocol() error {
	var err error
	if h.service != nil {
		err = h.service.Close()
	}
	if h.masqueradeTransport != nil {
		err = errors.Join(err, h.masqueradeTransport.RuntimeCloseAndWait())
	}
	if err != nil {
		return fmt.Errorf("QUIC protocol cleanup incomplete: %v", err)
	}
	return nil
}

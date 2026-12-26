package shadowsocks

import (
	"errors"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
)

var _ inbound.RuntimePreparedInbound = (*Inbound)(nil)

func (h *Inbound) RuntimeValidate() error {
	if h.runtime == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	if err := h.listener.ValidateRuntime(); err != nil {
		return err
	}
	if err := validateRuntimePacketContext(); err != nil {
		return err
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
		return nil
	})
}

func (h *Inbound) closeRuntimeProtocol() error {
	return nil
}

var _ inbound.RuntimePreparedInbound = (*MultiInbound)(nil)

func (h *MultiInbound) RuntimeValidate() error {
	if h.runtime == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	if err := h.listener.ValidateRuntime(); err != nil {
		return err
	}
	if err := validateRuntimePacketContext(); err != nil {
		return err
	}
	return nil
}

func (h *MultiInbound) RuntimeListeners() []*listener.Listener {
	return []*listener.Listener{h.listener}
}

func (h *MultiInbound) PrepareRuntime(stage adapter.StartStage, _ *adapter.Scope) error {
	if err := h.RuntimeValidate(); err != nil {
		return err
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	return h.runtime.Prepare(func() error {
		return nil
	})
}

func (h *MultiInbound) closeRuntimeProtocol() error {
	return nil
}

var _ inbound.RuntimePreparedInbound = (*RelayInbound)(nil)

func (h *RelayInbound) RuntimeValidate() error {
	if h.runtime == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	if err := h.listener.ValidateRuntime(); err != nil {
		return err
	}
	if err := validateRuntimePacketContext(); err != nil {
		return err
	}
	return nil
}

func (h *RelayInbound) RuntimeListeners() []*listener.Listener {
	return []*listener.Listener{h.listener}
}

func (h *RelayInbound) PrepareRuntime(stage adapter.StartStage, _ *adapter.Scope) error {
	if err := h.RuntimeValidate(); err != nil {
		return err
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	return h.runtime.Prepare(func() error {
		return nil
	})
}

func (h *RelayInbound) closeRuntimeProtocol() error {
	return nil
}

package direct

import (
	"errors"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
)

var _ inbound.RuntimePreparedInbound = (*Inbound)(nil)

func (i *Inbound) RuntimeValidate() error {
	if i.runtime == nil {
		return errors.New("inbound has no staged runtime binding")
	}
	if err := i.listener.ValidateRuntime(); err != nil {
		return err
	}
	return nil
}

func (i *Inbound) RuntimeListeners() []*listener.Listener { return []*listener.Listener{i.listener} }

func (i *Inbound) PrepareRuntime(stage adapter.StartStage, _ *adapter.Scope) error {
	if err := i.RuntimeValidate(); err != nil {
		return err
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	return i.runtime.Prepare(func() error {
		return nil
	})
}

func (i *Inbound) closeRuntimeProtocol() error {
	if i.udpNat != nil {
		i.udpNat.Purge()
	}
	return nil
}

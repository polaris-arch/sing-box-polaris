package vmess

import (
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/transport/runtimeingress"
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
		if err := h.service.Start(); err != nil {
			return err
		}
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
	if h.service != nil {
		return h.service.Close()
	}
	return nil
}

// Legacy alter-ID maintenance may finish after Close. Its maps are private;
// the sole captured external callback (the clock provider) is fenced separately.
func wrapTime(r *runtimeingress.Binding, clock func() time.Time) func() time.Time {
	if r == nil {
		return clock
	}
	return func() time.Time {
		leave, err := r.Acquire()
		if err != nil {
			return time.Now()
		}
		defer leave()
		return clock()
	}
}

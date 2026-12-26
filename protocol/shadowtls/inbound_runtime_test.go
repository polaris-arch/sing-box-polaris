package shadowtls

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/internal/runtimeingresstest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

func TestRuntimeIngressConstructorAndPreparationRemainInert(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	ctx, scope := runtimeingresstest.Construction(f)
	defer scope.Close()
	member, err := NewInbound(ctx, nil, log.NewNOPFactory().Logger(), "in", option.ShadowTLSInboundOptions{Version: 1, Handshake: option.ShadowTLSHandshakeOptions{ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443}}})
	if err != nil {
		t.Fatal(err)
	}
	prepared, ok := member.(inbound.RuntimePreparedInbound)
	if !ok {
		t.Fatal("constructor has no staged protocol contract")
	}
	for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart, adapter.StartStateStart} {
		if err := prepared.PrepareRuntime(stage, scope); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range prepared.RuntimeListeners() {
		if l.RuntimeStatus().Phase != "inert" {
			t.Fatal("protocol preparation bound or activated listener")
		}
	}
	if f.GraphAcquires.Load() != 0 || f.SourceAcquires.Load() != 0 {
		t.Fatal("inert preparation attempted incoming admission")
	}
}

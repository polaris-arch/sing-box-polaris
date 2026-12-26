package shadowsocks

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/internal/runtimeingresstest"
	"github.com/sagernet/sing-box/transport/runtimeingress"
)

type runtimeRelayAuthFixture struct{}

func TestRuntimeShadowsocksPacketBindingKeepsAuthenticationAndExactLineage(t *testing.T) {
	f := runtimeingresstest.NewFixture()
	construction, scope := runtimeingresstest.Construction(f)
	defer scope.Close()
	state, finish, err := runtimeingress.NewBinding(construction, func() error { return nil })
	finish()
	if err != nil {
		t.Fatal(err)
	}
	handler := &runtimeUpstreamHandler{runtime: state}
	incoming, graph := f.Context()
	bind, release, err := handler.RetainPacketContext(incoming)
	if err != nil {
		t.Fatal(err)
	}
	graph.Release()
	final := bind(context.WithValue(context.Background(), runtimeRelayAuthFixture{}, "authenticated relay user"))
	if final.Value(runtimeRelayAuthFixture{}) != "authenticated relay user" {
		t.Fatal("lifetime binding discarded relay authentication")
	}
	_, leave, err := state.EnterRuntimeIngress(final)
	if err != nil {
		t.Fatal(err)
	}
	leave()
	release()
	release()
	if f.Graphs.Load() != 0 || f.Resources.Load() != 0 {
		t.Fatal("session tail leaked exact ownership")
	}
	if _, _, err := state.EnterRuntimeIngress(final); err == nil {
		t.Fatal("terminal session context reopened active graph admission")
	}
}

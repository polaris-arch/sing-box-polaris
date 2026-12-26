package hysteria

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/protocol/internal/quicclient"
	M "github.com/sagernet/sing/common/metadata"
)

func TestOutboundRejectsSealedReceiverBeforeClientAccess(t *testing.T) {
	owner, err := runtimegraph.NewResourceOwner(context.Background(), adapter.RuntimeResourceID{Incarnation: "quic-node", Sequence: 1}, nil, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	owner.Seal()
	ctx := adapter.ContextWithRuntimeResourceSource(context.Background(), owner)
	h := &Outbound{runtime: quicclient.New(ctx, false)}
	defer h.runtime.Close()
	// A dispatched call would touch the deliberately absent logger/client.
	if _, err = h.DialContext(context.Background(), "tcp", M.Socksaddr{}); err == nil {
		t.Fatal("sealed receiver dispatched")
	}
	if _, err = h.ListenPacket(context.Background(), M.Socksaddr{}); err == nil {
		t.Fatal("sealed UDP receiver dispatched")
	}
}

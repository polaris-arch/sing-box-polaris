package direct

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type destinationRouter struct {
	adapter.Router
	received adapter.InboundContext
}

func (r *destinationRouter) RouteConnectionEx(_ context.Context, _ net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.received = metadata
}

func (r *destinationRouter) RoutePacketConnectionEx(_ context.Context, _ N.PacketConn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	r.received = metadata
}

func TestDirectDestinationOverride(t *testing.T) {
	origin := M.ParseSocksaddr("192.0.2.10:8080")
	for _, test := range []struct {
		host string
		port uint16
		want string
	}{
		{"proxy.example", 0, "proxy.example:8080"},
		{"proxy.example", 443, "proxy.example:443"},
		{"2001:db8::1", 0, "[2001:db8::1]:8080"},
		{"", 443, "192.0.2.10:443"},
		{"", 0, "192.0.2.10:8080"},
	} {
		t.Run(test.want, func(t *testing.T) {
			router := new(destinationRouter)
			inbound, err := NewInbound(t.Context(), router, log.NewNOPFactory().Logger(), "in", option.DirectInboundOptions{OverrideAddress: test.host, OverridePort: test.port})
			if err != nil {
				t.Fatal(err)
			}
			in := inbound.(*Inbound)
			in.NewConnection(t.Context(), nil, adapter.InboundContext{OriginDestination: origin}, nil)
			want := M.ParseSocksaddr(test.want)
			if got := router.received.Destination; got != want || router.received.OriginDestination != origin {
				t.Errorf("TCP destination = %v, want %v with original %v", got, want, origin)
			}
			router.received = adapter.InboundContext{}
			in.NewPacketConnectionEx(t.Context(), new(ingressPacketFixture), M.Socksaddr{}, origin, nil)
			if got := router.received.Destination; got != want || router.received.OriginDestination != origin {
				t.Errorf("UDP destination = %v, want %v with original %v", got, want, origin)
			}
		})
	}
}

func TestDirectUDPAssignedPort(t *testing.T) {
	router := new(destinationRouter)
	inbound, err := NewInbound(t.Context(), router, log.NewNOPFactory().Logger(), "in", option.DirectInboundOptions{OverrideAddress: "proxy.example"})
	if err != nil {
		t.Fatal(err)
	}
	in := inbound.(*Inbound)
	socket, err := in.listener.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	bound := M.SocksaddrFromNet(socket.LocalAddr())
	in.NewPacketConnectionEx(t.Context(), new(ingressPacketFixture), M.Socksaddr{}, in.listener.UDPAddr(), nil)
	want := M.ParseSocksaddrHostPort("proxy.example", bound.Port)
	if bound.Port == 0 || router.received.OriginDestination != bound || router.received.Destination != want {
		t.Fatalf("bound %v, original %v, routed %v, want %v", bound, router.received.OriginDestination, router.received.Destination, want)
	}
}

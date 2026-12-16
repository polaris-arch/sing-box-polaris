package ikev2

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/device"
	"github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
)

type configuredDevice struct{ device.Device }

func (configuredDevice) UpdateConfiguration(device.Configuration) error { return nil }
func (configuredDevice) Start() error                                   { return nil }

func fixtureClient(logical *ClientEndpoint) *ClientEndpoint {
	c := &ClientEndpoint{logger: log.NewNOPFactory().Logger(), device: configuredDevice{}, statusUpdated: make(chan struct{}), logical: logical}
	c.state.Store(new(clientState))
	return c
}

func TestRestoredClientServesPublishedEndpoint(t *testing.T) {
	published := fixtureClient(nil)
	created, err := NewDNSTransport(context.Background(), log.NewNOPFactory().Logger(), "dns", option.IKEv2DNSServerOptions{Endpoint: "vpn"})
	if err != nil {
		t.Fatal(err)
	}
	dns := created.(*DNSTransport)
	defer dns.dnsLifecycle.Close()
	dns.dialer = published
	if err = published.installDNSTransport(dns); err != nil {
		t.Fatal(err)
	}
	statusUpdated := published.StatusUpdated()
	restored := fixtureClient(published)
	server := netip.MustParseAddr("192.0.2.53")
	err = restored.handleTunnelConfiguration(ikev2.TunnelConfigurationEvent{Configuration: ikev2.TunnelConfiguration{DNS: []netip.Addr{server}}})
	if err != nil {
		t.Fatal(err)
	}
	if addresses := dns.ServerAddresses(); len(addresses) != 1 || addresses[0] != server {
		t.Fatalf("restored client left the pushed DNS servers at %v", addresses)
	}
	restored.notifyStatusUpdated()
	select {
	case <-statusUpdated:
	default:
		t.Fatal("status subscriber missed the restored client")
	}
}

type startFailureDevice struct{ configuredDevice }

func (startFailureDevice) Start() error { return syscall.EBUSY }

func TestSystemDeviceConflictStopsSession(t *testing.T) {
	if !C.RuntimeClientHandoff(runtime.GOOS, C.TypeIKEv2Client, true) {
		t.Skip("exclusive system devices are Linux, macOS and Windows only")
	}
	c := fixtureClient(nil)
	c.RuntimeClient = &device.RuntimeClient{Callbacks: outbound.NewRuntimeIOFence(nil)}
	c.system = true
	c.device = startFailureDevice{}
	err := c.handleTunnelConfiguration(ikev2.TunnelConfigurationEvent{})
	if !E.IsMulti(err, ikev2.ErrClientAuthenticationFailed) || !errors.Is(err, syscall.EBUSY) {
		t.Fatalf("device conflict left the session retrying: %v", err)
	}
}

func TestWaitHandoffResumesIdleClient(t *testing.T) {
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Server:         option.ServerOptions{Server: "127.0.0.1", ServerPort: 1}.Build(),
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte("test")},
		RemoteID:       "server.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	c := fixtureClient(nil)
	c.client = client
	c.onDemand = true
	client.Suspend()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	scope := adapter.NewScope(ctx, c.logger)
	defer scope.Close()
	scope.Add(client.Close)
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}
	if err = c.WaitHandoff(ctx); err == nil || client.Status().Suspended {
		t.Fatalf("idle candidate stayed suspended: %v", err)
	}
}

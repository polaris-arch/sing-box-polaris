package openvpn

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/device"
	ovpn "github.com/sagernet/sing-openvpn"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

type materialResourceDirectoryManager struct{ filemanager.Manager }

func (m materialResourceDirectoryManager) ConfigurationDirectoryPath(path string) string {
	return m.BasePath(path)
}

func TestMaterialSourcePreservesEmptyAndUsesWindowsResourceBase(t *testing.T) {
	directory := t.TempDir()
	ctx := filemanager.WithDefault(context.Background(), directory, "", 0, 0)
	if material, err := materialSource(ctx, "tls.client_certificate", nil, "client.pem"); err != nil || material.Path != "client.pem" {
		t.Fatalf("ordinary file manager changed material: %+v, %v", material, err)
	}
	ctx = service.ContextWith[filemanager.Manager](ctx, materialResourceDirectoryManager{service.FromContext[filemanager.Manager](ctx)})
	for _, path := range []string{"", "client.pem"} {
		material, err := materialSource(ctx, "tls.client_certificate", nil, path)
		if err != nil {
			t.Fatal(err)
		}
		expected := path
		if runtime.GOOS == "windows" && path != "" {
			expected = filepath.Join(directory, path)
		}
		if material.Path != expected {
			t.Fatalf("material path = %q; want %q", material.Path, expected)
		}
	}
	if _, err := materialSource(ctx, "tls.client_certificate", []string{"inline"}, "client.pem"); err == nil {
		t.Fatal("inline material and a path must still conflict")
	}
}

func TestRuntimeClientDetachesFromClosedDevice(t *testing.T) {
	fence := outbound.NewRuntimeIOFence(nil)
	_ = fence.RuntimeCloseAndWait()
	c := &ClientEndpoint{RuntimeClient: &device.RuntimeClient{Callbacks: fence}}
	if err := c.DetachReturn(nil); err != nil {
		t.Fatal("detaching from the closed physical client failed:", err)
	}
}

type startFailureDevice struct{ device.Device }

func (startFailureDevice) UpdateConfiguration(device.Configuration) error { return nil }
func (startFailureDevice) Start() error                                   { return syscall.EBUSY }

func TestRuntimeSystemClientDeviceConflictStopsSession(t *testing.T) {
	if !C.RuntimeClientHandoff(runtime.GOOS, C.TypeOpenVPNClient, true) {
		t.Skip("exclusive system devices are Linux, macOS and Windows only")
	}
	r := &device.RuntimeClient{Callbacks: outbound.NewRuntimeIOFence(nil)}
	c := &ClientEndpoint{RuntimeClient: r, logger: log.NewNOPFactory().Logger(), system: true, device: startFailureDevice{}, statusUpdated: make(chan struct{})}
	c.state.Store(&clientState{})
	err := c.handleTunnelConfiguration(ovpn.TunnelConfigurationEvent{})
	if terminal, ok := E.Cast[interface{ Terminal() bool }](err); !ok || !terminal.Terminal() || !errors.Is(err, syscall.EBUSY) {
		t.Fatalf("device conflict left the session retrying: %v", err)
	}
}

type refusingDialer struct{}

func (refusingDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, syscall.ECONNREFUSED
}

func (refusingDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, syscall.ECONNREFUSED
}

func TestRuntimeWaitHandoffStopsAfterEveryServerFailed(t *testing.T) {
	c := &ClientEndpoint{outboundDialer: refusingDialer{}, statusUpdated: make(chan struct{}), remotesExhausted: make(chan struct{})}
	c.unexhaustedRemotes.Store(1)
	client, err := ovpn.NewClient(ovpn.ClientOptions{
		Context: context.Background(),
		Mode:    ovpn.ModeStaticKey,
		Transport: ovpn.ClientTransportOptions{
			Remotes:                     []ovpn.Remote{{Host: "127.0.0.1", Port: 1194}},
			DialContextWithAddressIndex: c.transportDialContextWithAddressIndex,
			Protocol:                    "tcp",
		},
		DataChannel: ovpn.ClientDataChannelOptions{Cipher: "AES-256-CBC"},
		StaticKey:   ovpn.Material{Content: make([]byte, 256)},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.client = client
	defer client.Close()
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = c.RuntimeWaitHandoff(ctx)
	if err == nil || ctx.Err() != nil {
		t.Fatalf("candidate kept waiting after every server failed: %v", err)
	}
}

func TestRuntimeOpenVPNInterfaceUpdateWakesReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempted := make(chan struct{})
		client, err := ovpn.NewClient(ovpn.ClientOptions{
			Context: t.Context(),
			Mode:    ovpn.ModeStaticKey,
			Transport: ovpn.ClientTransportOptions{
				Remotes:  []ovpn.Remote{{Host: "127.0.0.1", Port: 1194}},
				Protocol: "tcp",
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					select {
					case attempted <- struct{}{}:
						return nil, syscall.ENETUNREACH
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				},
			},
			DataChannel: ovpn.ClientDataChannelOptions{Cipher: "AES-256-CBC"},
			StaticKey:   ovpn.Material{Content: make([]byte, 256)},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		endpoint := &ClientEndpoint{client: client}
		if err := client.Start(); err != nil {
			t.Fatal(err)
		}
		<-attempted
		synctest.Wait()
		started := time.Now()
		endpoint.InterfaceUpdated(t.Context())
		<-attempted
		if time.Since(started) != 0 {
			t.Fatalf("interface update left client waiting %v before retry", time.Since(started))
		}
		synctest.Wait()
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		endpoint.InterfaceUpdated(t.Context())
		if err := client.WaitReady(t.Context()); !errors.Is(err, ovpn.ErrClientClosed) {
			t.Fatalf("interface update changed the closed client: %v", err)
		}
	})
}

type mtuRecordingDevice struct {
	device.Device
	mtu uint32
}

func (d *mtuRecordingDevice) UpdateConfiguration(configuration device.Configuration) error {
	d.mtu = configuration.MTU
	return nil
}
func (d *mtuRecordingDevice) Start() error { return nil }

func TestClientConfiguredMTUOverridesPushedTunMTU(t *testing.T) {
	for _, testCase := range []struct {
		configured, pushed, want uint32
	}{
		{configured: 1380, pushed: 1500, want: 1380},
		{configured: 0, pushed: 1450, want: 1450},
		{configured: 0, pushed: 0, want: 1500},
	} {
		recorder := &mtuRecordingDevice{}
		c := &ClientEndpoint{logger: log.NewNOPFactory().Logger(), device: recorder, mtu: testCase.configured, statusUpdated: make(chan struct{})}
		c.state.Store(&clientState{})
		err := c.handleTunnelConfiguration(ovpn.TunnelConfigurationEvent{Configuration: ovpn.TunnelConfiguration{TunMTU: testCase.pushed}})
		if err != nil {
			t.Fatal(err)
		}
		if recorder.mtu != testCase.want || c.state.Load().tunnelInfo.MTU != testCase.want {
			t.Fatalf("configured %d pushed %d: device MTU %d, reported %d, want %d", testCase.configured, testCase.pushed, recorder.mtu, c.state.Load().tunnelInfo.MTU, testCase.want)
		}
	}
}

package openvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/tls"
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

func fixtureRuntimeClient() *runtimeClientState {
	ctx, cancel := context.WithCancel(context.Background())
	return &runtimeClientState{ctx: ctx, cancel: cancel, scope: adapter.NewScope(ctx, log.NewNOPFactory().Logger()), callbacks: outbound.NewRuntimeIOFence(nil), carriers: outbound.NewRuntimeIOFenceSet(), closeDone: make(chan struct{})}
}

func TestRuntimeClientPublicationRequiresCompletedStage(t *testing.T) {
	r := fixtureRuntimeClient()
	defer r.close()
	e := &ClientEndpoint{runtime: r}
	if _, err := e.RuntimePreparePublication(); err == nil {
		t.Fatal("unprepared client admitted")
	}
	r.stageDone = make(chan struct{})
	r.staged = true
	close(r.stageDone)
	publish, err := e.RuntimePreparePublication()
	if err != nil {
		t.Fatal(err)
	}
	if r.gate.Load() || r.ingress.Load() {
		t.Fatal("prepare published")
	}
	publish()
	if !r.gate.Load() || !r.ingress.Load() {
		t.Fatal("publication missing")
	}
	e.RuntimeStop()
	if r.ingress.Load() || !r.gate.Load() {
		t.Fatal("retirement stopped retained flows")
	}
}

func TestRuntimeClientPortRetiresWithActivePhysical(t *testing.T) {
	first, second := fixtureRuntimeClient(), fixtureRuntimeClient()
	defer second.close()
	logical := &ClientEndpoint{runtime: first, handoff: &runtimeClientHandoff{}}
	retiring := logical.RuntimePortRetiring()
	_ = first.close()
	select {
	case <-retiring:
	default:
		t.Fatal("closed physical client kept its return path")
	}
	if err := logical.DetachReturn(nil); err != nil {
		t.Fatal("detaching from the closed physical client failed:", err)
	}
	logical.handoff.active.Store(&ClientEndpoint{runtime: second})
	select {
	case <-logical.RuntimePortRetiring():
		t.Fatal("restored physical client inherited the retired return path")
	default:
	}
}

type startFailureDevice struct{ device.Device }

func (startFailureDevice) UpdateConfiguration(device.Configuration) error { return nil }
func (startFailureDevice) Start() error                                   { return syscall.EBUSY }

func TestRuntimeSystemClientDeviceConflictStopsSession(t *testing.T) {
	if !C.RuntimeClientHandoff(runtime.GOOS, C.TypeOpenVPNClient, true) {
		t.Skip("exclusive system devices are Linux, macOS and Windows only")
	}
	r := fixtureRuntimeClient()
	defer r.close()
	c := &ClientEndpoint{logger: log.NewNOPFactory().Logger(), system: true, runtime: r, device: startFailureDevice{}, statusUpdated: make(chan struct{})}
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

func TestRuntimeClientJoinsCallbacksBeforeDeviceCleanup(t *testing.T) {
	r := fixtureRuntimeClient()
	leave, err := r.callbacks.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	nativeClosed := make(chan struct{})
	r.nativeClose = func() error { close(nativeClosed); return nil }
	deviceClosed := make(chan struct{})
	r.scope.Add(func() error { close(deviceClosed); return nil })
	done := make(chan struct{})
	go func() { defer close(done); _ = r.close() }()
	select {
	case <-nativeClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("native stop not requested")
	}
	select {
	case <-deviceClosed:
		t.Fatal("device destroyed while callback admitted")
	default:
	}
	leave()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callback completion not joined")
	}
	select {
	case <-deviceClosed:
	default:
		t.Fatal("device cleanup missing")
	}
}

func TestRuntimeClientLateNativeConstructorCompensates(t *testing.T) {
	r := fixtureRuntimeClient()
	if err := r.close(); err != nil {
		t.Fatal(err)
	}
	calls := 0
	failure := errors.New("native close failed")
	err := r.installNative(func() error { calls++; return failure })
	if calls != 1 || !tls.IsRuntimeCleanupIncomplete(err) {
		t.Fatal("late constructor lost cleanup uncertainty")
	}
}

func TestRuntimeClientNativeCloseResult(t *testing.T) {
	closedTLS := errors.Join(outbound.ErrRuntimeClosePending, fmt.Errorf("close-notify: %w", net.ErrClosed))
	failure := errors.New("native close failed")
	for _, test := range []struct {
		name    string
		native  error
		carrier error
		wantErr bool
	}{
		{name: "joined close", native: closedTLS},
		{name: "native failure", native: errors.Join(closedTLS, failure), wantErr: true},
		{name: "carrier failure", native: closedTLS, carrier: failure, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := fixtureRuntimeClient()
			creation, err := r.carriers.Begin()
			if err != nil {
				t.Fatal(err)
			}
			err = creation.Register(outbound.NewRuntimeIOFence(func() error { return test.carrier }))
			creation.Done()
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			r.nativeClose = func() error { calls++; return test.native }
			first := r.close()
			if (first != nil) != test.wantErr || (test.wantErr && !tls.IsRuntimeCleanupIncomplete(first)) {
				t.Fatalf("native cleanup result: %v", first)
			}
			if r.close() != first || calls != 1 {
				t.Fatal("native cleanup result changed")
			}
		})
	}
}

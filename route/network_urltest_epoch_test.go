package route

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

type offlineEpochMonitor struct{ tun.DefaultInterfaceMonitor }

func (*offlineEpochMonitor) DefaultInterface() *control.Interface { return nil }

func TestInterfaceEpochInvalidatesBeforeStartAndOfflineReturn(t *testing.T) {
	ctx := pause.WithDefaultManager(context.Background())
	history := urltest.NewHistoryStorage()
	defer history.Close()
	old := history.Epoch()
	oldUpdate, cancel := context.WithCancel(ctx)
	r := &NetworkManager{urlTestHistory: history, interfaceUpdateCancel: cancel}
	r.notifyInterfaceUpdate(nil, 0)
	if oldUpdate.Err() == nil {
		t.Fatal("previous preparation not canceled")
	}
	if history.IsCurrent(old) || history.IsCurrent(history.Epoch()) {
		t.Fatal("not-started transition left admission ready")
	}
	first := history.Epoch()
	r.startedCtx = ctx
	r.pauseManager = service.FromContext[pause.Manager](ctx)
	r.logger = log.NewNOPFactory().Logger()
	r.interfaceMonitor = &offlineEpochMonitor{}
	r.notifyInterfaceUpdate(nil, 0)
	if first == history.Epoch() {
		t.Fatal("second transition did not invalidate")
	}
	if !r.pauseManager.IsNetworkPaused() || history.IsCurrent(history.Epoch()) {
		t.Fatal("offline early return woke probes")
	}
	if history.MarkReady(first) {
		t.Fatal("old completion readied offline epoch")
	}
}

func TestSecondAddressFamilyRefreshesEpochWithoutRequestingReset(t *testing.T) {
	history := urltest.NewHistoryStorage()
	defer history.Close()
	r := &NetworkManager{urlTestHistory: history}
	previous := history.Epoch()
	iface := &control.Interface{Index: 1, Name: "en0"}
	r.notifyInterfaceUpdate(iface, tun.FlagAddressFamilyAdded)
	if history.Epoch() == previous || r.networkResetPending {
		t.Fatal("expected a fresh probe epoch without a connection reset")
	}
	r.notifyInterfaceUpdate(nil, 0)
	r.notifyInterfaceUpdate(iface, tun.FlagAddressFamilyAdded)
	if !r.networkResetPending {
		t.Fatal("address addition erased a pending network loss")
	}
}

type readyEpochMonitor struct {
	tun.DefaultInterfaceMonitor
	mu      sync.Mutex
	current *control.Interface
}

func (m *readyEpochMonitor) DefaultInterface() *control.Interface {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current
}
func (m *readyEpochMonitor) AndroidVPNEnabled() bool { return false }

func TestInterfaceChangesSegmentCellularTrafficBeforeStatusRead(t *testing.T) {
	traffic := trafficcontrol.NewManager()
	wifi := &control.Interface{Index: 1, Name: "wifi"}
	cellular := &control.Interface{Index: 2, Name: "cellular"}
	monitor := &readyEpochMonitor{current: wifi}
	r := &NetworkManager{interfaceMonitor: monitor, trafficStats: traffic}
	r.networkInterfaces.Store([]adapter.NetworkInterface{
		{Interface: *wifi, Type: C.InterfaceTypeWIFI},
		{Interface: *cellular, Type: C.InterfaceTypeCellular},
	})
	changeInterface := func(current *control.Interface) {
		monitor.current = current
		r.notifyInterfaceUpdate(current, 0)
	}
	outbound := &referenceTestOutbound{tag: "routed"}
	metadata := adapter.InboundContext{OutboundChain: []adapter.Outbound{outbound}}
	flow := traffic.RoutedFlow(t.Context(), metadata, nil, outbound)
	flow.AttachFlow(nil)
	flow.CountForward(2) // default interface has not been observed yet
	flow.CountReverse(3)
	changeInterface(wifi)
	flow.CountForward(20)
	flow.CountReverse(30)
	changeInterface(cellular)
	flow.CountForward(5)
	r.notifyInterfaceUpdate(wifi, 0) // a late callback cannot restore the old interface
	flow.CountReverse(7)
	changeInterface(wifi)
	flow.CountForward(11)
	flow.CountReverse(13)
	changeInterface(cellular)
	flow.CountForward(17)
	flow.CountReverse(19)
	flow.CloseFlow(tun.FlowCloseFinished)
	traffic.Clear()

	assertTotals := func(wantUp, wantDown, wantCellular, wantNonCellular int64) {
		t.Helper()
		up, down, cell, other := traffic.TotalsByNetwork()
		if up != wantUp || down != wantDown || cell != wantCellular || other != wantNonCellular {
			t.Fatalf("totals = (%d, %d, %d, %d), want (%d, %d, %d, %d)", up, down, cell, other, wantUp, wantDown, wantCellular, wantNonCellular)
		}
	}
	assertTotals(55, 72, 48, 74) // first status read, after multiple changes
	changeInterface(nil)
	changeInterface(&control.Interface{Index: 3, Name: "pending"}) // type metadata is absent
	next := traffic.RoutedFlow(t.Context(), metadata, nil, outbound)
	next.AttachFlow(nil)
	next.CountForward(1)
	next.CountReverse(1)
	changeInterface(wifi)
	next.CountForward(23)
	next.CountReverse(29)
	assertTotals(79, 102, 48, 126)
}

type testTrafficInventory struct {
	rulesNetworkTestPlatform
	interfaces []adapter.NetworkInterface
}

func (*testTrafficInventory) UsePlatformNetworkInterfaces() bool { return true }
func (p *testTrafficInventory) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return p.interfaces, nil
}

func TestTrafficUsesRefreshedTypeWithoutDefaultInterfaceChange(t *testing.T) {
	traffic := trafficcontrol.NewManager()
	iface := control.Interface{Index: 40000, Name: "traffic-test", Flags: net.FlagUp}
	platform := new(testTrafficInventory)
	r := &NetworkManager{
		platformInterface: platform, interfaceMonitor: &readyEpochMonitor{current: &iface},
		trafficStats: traffic, interfaceFinder: control.NewDefaultInterfaceFinder(), logger: log.NewNOPFactory().Logger(),
	}
	defer func() {
		r.environmentUpdateAccess.Lock()
		if r.environmentUpdateTimer != nil {
			r.environmentUpdateTimer.Stop()
		}
		r.environmentUpdateAccess.Unlock()
	}()
	outbound := &referenceTestOutbound{tag: "routed"}
	metadata := adapter.InboundContext{OutboundChain: []adapter.Outbound{outbound}}
	flow := traffic.RoutedFlow(t.Context(), metadata, nil, outbound)
	flow.AttachFlow(nil)
	flow.CountForward(7)
	platform.interfaces = []adapter.NetworkInterface{{Interface: iface, Type: C.InterfaceTypeCellular}}
	if err := r.UpdateInterfaces(); err != nil {
		t.Fatal(err)
	}
	flow.CountForward(11)
	platform.interfaces = nil
	if err := r.UpdateInterfaces(); err != nil {
		t.Fatal(err)
	}
	flow.CountForward(13)
	if up, _, cellular, nonCellular := traffic.TotalsByNetwork(); up != 31 || cellular != 11 || nonCellular != 0 || r.networkResetPending {
		t.Fatalf("totals = (%d, %d, %d), route reset pending = %v", up, cellular, nonCellular, r.networkResetPending)
	}
}

type heldEpochWIFI struct{ entered, release chan struct{} }

func (m *heldEpochWIFI) ReadWIFIState(context.Context) adapter.WIFIState {
	close(m.entered)
	<-m.release
	return adapter.WIFIState{SSID: "test"}
}
func (*heldEpochWIFI) Start() error { return nil }
func (*heldEpochWIFI) Close() error { return nil }

func TestNetworkReadinessFollowsEnvironmentPreparation(t *testing.T) {
	ctx := pause.WithDefaultManager(context.Background())
	pm := service.FromContext[pause.Manager](ctx)
	pm.NetworkPause()
	history := urltest.NewHistoryStorage()
	defer history.Close()
	epoch := history.AdvanceNetworkEpoch()
	iface := &control.Interface{Index: 1, Name: "test"}
	monitor := &readyEpochMonitor{current: iface}
	wifi := &heldEpochWIFI{make(chan struct{}), make(chan struct{})}
	r := &NetworkManager{ctx: ctx, urlTestHistory: history, pauseManager: pm, interfaceMonitor: monitor, needWIFIState: true, wifiMonitor: wifi, wifiState: adapter.WIFIState{SSID: "test"}, logger: log.NewNOPFactory().Logger()}
	// Explicit gateway plus SSID prevents system gateway/neighbor discovery.
	r.networkInterfaces.Store([]adapter.NetworkInterface{{Interface: *iface, Gateways: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}})
	woke := make(chan bool, 1)
	callback := pm.RegisterCallback(func(event int) {
		if event == pause.EventNetworkWake {
			woke <- r.NetworkEnvironment() != 0 && history.IsCurrent(epoch)
		}
	})
	defer pm.UnregisterCallback(callback)
	finished := make(chan struct{})
	go func() { r.updateInterface(ctx, iface, epoch); close(finished) }()
	select {
	case <-wifi.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("WIFI barrier")
	}
	if history.IsCurrent(epoch) || !pm.IsNetworkPaused() {
		t.Fatal("admitted before environment prepared")
	}
	if _, _, err := history.ProbeContext(ctx, epoch); err == nil {
		t.Fatal("direct probe admitted during preparation")
	}
	close(wifi.release)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("preparation did not finish")
	}
	select {
	case ready := <-woke:
		if !ready {
			t.Fatal("Wake before environment/readiness")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing Wake")
	}
}

func TestBoundInterfaceLossCancelsInFlightRecovery(t *testing.T) {
	ctx := pause.WithDefaultManager(context.Background())
	pm := service.FromContext[pause.Manager](ctx)
	pm.NetworkPause()
	history := urltest.NewHistoryStorage()
	defer history.Close()
	epoch := history.AdvanceNetworkEpoch()
	previous, cancel := context.WithCancel(ctx)
	defer cancel()
	wifi := &heldEpochWIFI{make(chan struct{}), make(chan struct{})}
	iface := &control.Interface{Index: 1, Name: "bound"}
	r := &NetworkManager{
		ctx: ctx, startedCtx: ctx, defaultOptions: adapter.NetworkOptions{BindInterface: iface.Name},
		urlTestHistory: history, pauseManager: pm, needWIFIState: true, wifiMonitor: wifi,
		interfaceUpdateCancel: cancel, logger: log.NewNOPFactory().Logger(),
	}
	r.bindInterface.Store(iface)
	finished := make(chan struct{})
	go func() { r.updateInterface(previous, iface, epoch); close(finished) }()
	select {
	case <-wifi.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("bound interface preparation did not start")
	}
	r.notifyBindInterfaceUpdate(nil)
	close(wifi.release)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("superseded preparation did not finish")
	}
	if previous.Err() == nil || history.Epoch() == epoch || !pm.IsNetworkPaused() {
		t.Fatal("stale preparation woke the disconnected bound interface")
	}
}

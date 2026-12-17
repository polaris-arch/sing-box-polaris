package libbox

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type monitorTestPlatform struct {
	PlatformInterface
	closeError     error
	startError     error
	onStart        func(InterfaceUpdateListener)
	onRegister     func(string)
	starts, closes atomic.Int32
}

func (p *monitorTestPlatform) StartDefaultInterfaceMonitor(l InterfaceUpdateListener) error {
	p.starts.Add(1)
	if p.onStart != nil {
		p.onStart(l)
	}
	return p.startError
}

func (p *monitorTestPlatform) CloseDefaultInterfaceMonitor(InterfaceUpdateListener) error {
	p.closes.Add(1)
	return p.closeError
}

func (*monitorTestPlatform) GetInterfaces() (NetworkInterfaceIterator, error) {
	return newIterator([]*NetworkInterface{{Name: "successor", Index: 12}}), nil
}

func (p *monitorTestPlatform) RegisterMyInterface(name string) {
	if p.onRegister != nil {
		p.onRegister(name)
	}
}

type monitorTestManager struct {
	adapter.NetworkManager
	monitor         tun.DefaultInterfaceMonitor
	calls           atomic.Int32
	entered, resume chan struct{}
	finder          control.InterfaceFinder
	dnsRead         func() []string
}

func (m *monitorTestManager) NetworkInterfaces() []adapter.NetworkInterface {
	var servers []string
	if m.dnsRead != nil {
		servers = m.dnsRead()
	}
	return []adapter.NetworkInterface{{Index: 12, DNSServers: servers}}
}

func (m *monitorTestManager) InterfaceMonitor() tun.DefaultInterfaceMonitor { return m.monitor }
func (m *monitorTestManager) InterfaceFinder() control.InterfaceFinder      { return m.finder }

func (m *monitorTestManager) UpdateInterfaces() error {
	m.calls.Add(1)
	if m.entered != nil {
		close(m.entered)
		<-m.resume
	}
	return nil
}

type monitorTestFinder struct {
	control.InterfaceFinder
	value  *control.Interface
	lookup func(int) (*control.Interface, error)
}

func (f monitorTestFinder) ByIndex(index int) (*control.Interface, error) {
	if f.lookup != nil {
		return f.lookup(index)
	}
	return f.value, nil
}

func createBoundMonitor(t *testing.T, w *platformInterfaceWrapper, manager *monitorTestManager, start bool) *platformDefaultInterfaceMonitor {
	t.Helper()
	// Actual route.New -> box.New order: Create before Initialize.
	m := w.CreateDefaultInterfaceMonitor(logger.NOP()).(*platformDefaultInterfaceMonitor)
	manager.monitor = m
	if err := w.Initialize(manager); err != nil {
		t.Fatal(err)
	}
	if start {
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func TestAndroidTunRegistrationUsesCurrentMonitorSlot(t *testing.T) {
	var external []string
	w := &platformInterfaceWrapper{iif: &monitorTestPlatform{onRegister: func(name string) { external = append(external, name) }}}
	monitor := createBoundMonitor(t, w, &monitorTestManager{}, true)
	t.Cleanup(func() { monitor.Close() })
	monitor.RegisterMyInterface("other")
	address := netip.MustParsePrefix("198.18.0.1/30")
	if err := w.registerAndroidTunInterface(monitor, "tun7", &tun.Options{Inet4Address: []netip.Prefix{address}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tun8", "tun9", "tun9"} {
		if err := w.registerAndroidTunInterface(monitor, name, nil); err != nil {
			t.Fatal(err)
		}
	}
	if names := monitor.MyInterfaces(); !slices.Equal(names, []string{"other", "tun9"}) || w.myTunName != "tun9" {
		t.Fatalf("interface projection = %v, wrapper = %q", names, w.myTunName)
	}
	if addresses := w.MyInterfaceAddress(); !slices.Equal(addresses, []netip.Addr{address.Addr()}) {
		t.Fatalf("route-only change replaced interface addresses: %v", addresses)
	}
	// A separately registered interface must survive even if its name matches
	// the name previously owned by the Android platform TUN.
	monitor.RegisterMyInterface("tun9")
	if names := monitor.MyInterfaces(); !slices.Equal(names, []string{"other", "tun9"}) {
		t.Fatalf("same interface name projected twice: %v", names)
	}
	if err := w.registerAndroidTunInterface(monitor, "tun10", nil); err != nil {
		t.Fatal(err)
	}
	if names := monitor.MyInterfaces(); !slices.Equal(names, []string{"other", "tun9", "tun10"}) {
		t.Fatalf("changed unrelated interface ownership: %v", names)
	}

	successor := createBoundMonitor(t, w, &monitorTestManager{}, true)
	t.Cleanup(func() { successor.Close() })
	if err := w.registerAndroidTunInterface(successor, "tun11", &tun.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := w.registerAndroidTunInterface(monitor, "stale", nil); err == nil {
		t.Fatal("previous monitor published a route handover after successor startup")
	}
	if err := w.registerAndroidTunInterface(monitor, "stale", &tun.Options{}); err == nil {
		t.Fatal("previous monitor republished an initial TUN after successor startup")
	}
	if names := successor.MyInterfaces(); !slices.Equal(names, []string{"tun11"}) || w.myTunName != "tun11" {
		t.Fatalf("successor interface projection = %v, wrapper = %q", names, w.myTunName)
	}
	if !slices.Equal(external, []string{"tun7", "tun8", "tun9", "tun10", "tun11"}) {
		t.Fatalf("foreign interface registrations = %v", external)
	}
}

func successorMonitor(t *testing.T, w *platformInterfaceWrapper) (*platformDefaultInterfaceMonitor, *monitorTestManager, *control.Interface) {
	expected := &control.Interface{Name: "successor", Index: 12}
	manager := &monitorTestManager{finder: monitorTestFinder{value: expected}}
	m := createBoundMonitor(t, w, manager, true)
	m.UpdateDefaultInterface("successor", 12, true, true)
	manager.calls.Store(0)
	return m, manager, expected
}

func assertSuccessor(t *testing.T, w *platformInterfaceWrapper, m *platformDefaultInterfaceMonitor, b *monitorTestManager, expected *control.Interface) {
	t.Helper()
	if b.calls.Load() != 0 || m.DefaultInterface() != expected {
		t.Fatalf("old A changed B: calls=%d default=%v", b.calls.Load(), m.DefaultInterface())
	}
	defaultInterface, expensive, constrained := w.monitorSnapshot()
	if defaultInterface != expected || !expensive || !constrained {
		t.Fatalf("old A changed B snapshot: default=%v expensive=%v constrained=%v", defaultInterface, expensive, constrained)
	}
	assertSuccessorNetworkProjection(t, w)
}

func TestMonitorClosedAIsolatedFromReloadB(t *testing.T) {
	w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
	a := &monitorTestManager{}
	old := createBoundMonitor(t, w, a, true)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	current, b, expected := successorMonitor(t, w)
	callbacks := 0
	current.RegisterCallback(func(*control.Interface, int) { callbacks++ })
	old.UpdateDefaultInterface("", -1, false, false)
	old.UpdateNetworkPath("old path")
	assertSuccessor(t, w, current, b, expected)
	if a.calls.Load() != 0 || callbacks != 0 {
		t.Fatal("sealed A delivered")
	}
}

func TestMonitorAlreadyDeliveringAIsolatedFromReloadB(t *testing.T) {
	for _, fixStack := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "android-worker"}[fixStack], func(t *testing.T) {
			previous := sFixAndroidStack
			sFixAndroidStack = fixStack
			defer func() { sFixAndroidStack = previous }()
			w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
			a := &monitorTestManager{entered: make(chan struct{}), resume: make(chan struct{})}
			old := createBoundMonitor(t, w, a, true)
			done := make(chan struct{})
			go func() { old.UpdateDefaultInterface("", -1, false, false); close(done) }()
			<-a.entered
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			old.defaultInterfaceAccess.Lock()
			retained := old.inFlight
			old.defaultInterfaceAccess.Unlock()
			if retained != 1 {
				t.Fatalf("in-flight erased at close: %d", retained)
			}
			current, b, expected := successorMonitor(t, w)
			close(a.resume)
			<-done
			assertSuccessor(t, w, current, b, expected)
			if a.calls.Load() != 1 || old.inFlight != 0 {
				t.Fatal("actual-return accounting changed")
			}
		})
	}
}

func TestMonitorPartialConstructionCloseCannotDetachLive(t *testing.T) {
	w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
	live, b, expected := successorMonitor(t, w)
	partial := createBoundMonitor(t, w, &monitorTestManager{}, false)
	if err := partial.Close(); err != nil {
		t.Fatal(err)
	}
	assertSuccessor(t, w, live, b, expected)
	if partial.Start() == nil {
		t.Fatal("late Start revived sealed monitor")
	}
	if w.Initialize(&monitorTestManager{monitor: live}) == nil {
		t.Fatal("second bind accepted")
	}
	if (&platformInterfaceWrapper{}).Initialize(&monitorTestManager{monitor: live}) == nil {
		t.Fatal("foreign wrapper bound")
	}
}

func TestMonitorCallbackSelfCloseAndFirstErrors(t *testing.T) {
	closeErr := errors.New("native close")
	platform := &monitorTestPlatform{closeError: closeErr}
	w := &platformInterfaceWrapper{iif: platform}
	m := createBoundMonitor(t, w, &monitorTestManager{}, true)
	var selfError error
	m.RegisterCallback(func(*control.Interface, int) { selfError = m.Close() })
	m.UpdateDefaultInterface("", -1, false, false)
	if selfError != closeErr || m.Close() != closeErr || platform.closes.Load() != 1 || m.inFlight != 0 {
		t.Fatal("close error/self-close changed")
	}
	startErr := errors.New("native start")
	platform = &monitorTestPlatform{startError: startErr, closeError: closeErr}
	w = &platformInterfaceWrapper{iif: platform}
	m = createBoundMonitor(t, w, &monitorTestManager{}, false)
	if m.Start() != startErr || w.activeMonitor != nil || !m.sealed || m.closeError != closeErr {
		t.Fatal("partial Start lost original error or remained live")
	}
}

func TestMonitorNativeIdentityAndSynchronousInitialUpdate(t *testing.T) {
	p := &monitorTestPlatform{onStart: func(l InterfaceUpdateListener) { l.UpdateDefaultInterface("", -1, false, false) }}
	w := &platformInterfaceWrapper{iif: p}
	a := &monitorTestManager{}
	first := createBoundMonitor(t, w, a, true)
	second := createBoundMonitor(t, w, &monitorTestManager{}, false)
	if a.calls.Load() != 1 {
		t.Fatal("synchronous initial callback was rejected")
	}
	if InterfaceUpdateListenerIdentity(first) == "" || InterfaceUpdateListenerIdentity(first) == InterfaceUpdateListenerIdentity(second) {
		t.Fatal("native identities reused")
	}
	var nilMonitor *platformDefaultInterfaceMonitor
	if InterfaceUpdateListenerIdentity(nil) != "" || InterfaceUpdateListenerIdentity(nilMonitor) != "" {
		t.Fatal("invalid identity accepted")
	}
}

type monitorForeignListener struct{}

func (monitorForeignListener) UpdateDefaultInterface(string, int32, bool, bool) {}
func (monitorForeignListener) UpdateNetworkPath(string)                         {}

func TestMonitorRejectForeignAndUnbound(t *testing.T) {
	if InterfaceUpdateListenerIdentity(monitorForeignListener{}) != "" {
		t.Fatal("foreign listener gained native identity")
	}
	w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
	m := w.CreateDefaultInterfaceMonitor(logger.NOP()).(*platformDefaultInterfaceMonitor)
	if m.Start() == nil {
		t.Fatal("unbound monitor started")
	}
	if w.Initialize(&monitorTestManager{monitor: (*platformDefaultInterfaceMonitor)(nil)}) == nil {
		t.Fatal("typed nil monitor bound")
	}
}

func TestMonitorAddressChangesOnSamePlatformInterface(t *testing.T) {
	w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
	var auditedInterface *control.Interface
	manager := &monitorTestManager{finder: monitorTestFinder{lookup: func(int) (*control.Interface, error) {
		return auditedInterface, nil
	}}}
	m := createBoundMonitor(t, w, manager, true)
	t.Cleanup(func() { m.Close() })
	updates := 0
	m.RegisterCallback(func(_ *control.Interface, _ int) { updates++ })
	for _, test := range []struct {
		ipv4, ipv6 string
		updates    int
	}{
		{"192.0.2.1/24", "2001:db8:1::1/64", 1},
		{"192.0.2.2/24", "2001:db8:1::1/64", 2},
		{"192.0.2.2/24", "2001:db8:1::2/64", 2},
		{"192.0.2.2/24", "2001:db8:2::1/64", 3},
	} {
		auditedInterface = &control.Interface{Name: "wifi", Index: 12, Addresses: []netip.Prefix{
			netip.MustParsePrefix(test.ipv4), netip.MustParsePrefix(test.ipv6),
		}}
		m.UpdateDefaultInterface("wifi", 12, false, false)
		if m.DefaultInterface() != auditedInterface || updates != test.updates {
			t.Fatalf("addresses %s, %s: updates = %d, want %d", test.ipv4, test.ipv6, updates, test.updates)
		}
	}
}

func TestMonitorRetriesOnlyLatestDefaultInterface(t *testing.T) {
	for _, test := range []string{"recover", "superseded", "closed"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var lookups int
				entered, release := make(chan struct{}), make(chan struct{})
				expected := &control.Interface{Name: "wifi", Index: 12}
				manager := &monitorTestManager{finder: monitorTestFinder{lookup: func(int) (*control.Interface, error) {
					lookups++
					if lookups == 1 {
						return nil, errors.New("interface not yet visible")
					}
					if test == "superseded" {
						close(entered)
						<-release
					}
					return expected, nil
				}}}
				w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
				m := createBoundMonitor(t, w, manager, true)
				defer m.Close()
				m.UpdateDefaultInterface("wifi", 12, false, false)
				if got := m.DefaultInterface(); got != nil {
					t.Fatalf("failed lookup projected %v", got)
				}
				if test == "closed" {
					m.Close()
				}
				if test == "superseded" {
					<-entered
					m.UpdateDefaultInterface("", -1, false, false)
					close(release)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				switch test {
				case "recover":
					if m.DefaultInterface() != expected || lookups != 2 {
						t.Fatalf("failed to recover without another notification: lookups=%d", lookups)
					}
				case "superseded":
					if m.DefaultInterface() != nil || lookups != 2 {
						t.Fatalf("the previous retry woke an offline interface: lookups=%d", lookups)
					}
				case "closed":
					if m.DefaultInterface() != nil || lookups != 1 {
						t.Fatalf("retry survived close: lookups=%d", lookups)
					}
				}
			})
		})
	}
}

// A joining fake mirrors dnsinfo.Watcher.Close without native DNS/network writes.
func TestMonitorDNSChangeOnSamePlatformInterface(t *testing.T) {
	if C.IsDarwin {
		t.Skip("Darwin DNS changes are owned by the system DNS source")
	}
	w := &platformInterfaceWrapper{iif: &monitorTestPlatform{}}
	m, manager, expected := successorMonitor(t, w)
	servers := []string{"192.0.2.1"}
	manager.dnsRead = func() []string { return servers }
	var callbacks int
	m.RegisterCallback(func(value *control.Interface, _ int) {
		if value != nil && value != expected {
			t.Fatal("DNS update changed interface")
		}
		callbacks++
	})
	m.UpdateDefaultInterface(expected.Name, int32(expected.Index), false, false)
	m.UpdateDefaultInterface(expected.Name, int32(expected.Index), false, false)
	servers[0] = "192.0.2.2"
	m.UpdateDefaultInterface(expected.Name, int32(expected.Index), false, false)
	if callbacks != 2 {
		t.Fatalf("DNS changes delivered %d callbacks, want 2", callbacks)
	}
	m.UpdateDefaultInterface("", -1, false, false)
	if m.defaultDNSServers != nil {
		t.Fatal("lost interface retained DNS")
	}
}

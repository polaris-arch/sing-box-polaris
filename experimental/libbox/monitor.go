package libbox

import (
	"math"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/service/powerreport"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

var (
	_ tun.DefaultInterfaceMonitor = (*platformDefaultInterfaceMonitor)(nil)
	_ InterfaceUpdateListener     = (*platformDefaultInterfaceMonitor)(nil)
)

// The identity is born in Go, independent of the Java proxy created for each call.
// Saturation fails closed rather than recycling an incarnation.
var interfaceMonitorIdentity atomic.Int64

func newInterfaceUpdateListenerIdentity() string {
	for {
		previous := interfaceMonitorIdentity.Load()
		if previous == math.MaxInt64 {
			return ""
		}
		if interfaceMonitorIdentity.CompareAndSwap(previous, previous+1) {
			return strconv.FormatInt(previous+1, 10)
		}
	}
}

// InterfaceUpdateListenerIdentity returns the immutable native monitor incarnation.
// Foreign listeners have no trusted monitor identity.
func InterfaceUpdateListenerIdentity(listener InterfaceUpdateListener) string {
	monitor, ok := listener.(*platformDefaultInterfaceMonitor)
	if !ok || monitor == nil {
		return ""
	}
	return monitor.identity
}

type platformDefaultInterfaceMonitor struct {
	platform                   *platformInterfaceWrapper
	logger                     logger.Logger
	identity                   string
	defaultInterfaceAccess     sync.Mutex
	networkManager             adapter.NetworkManager // assigned exactly once by Initialize
	started                    bool
	sealed                     bool
	inFlight                   int
	closeError                 error
	callbacks                  list.List[tun.DefaultInterfaceUpdateCallback]
	myInterfaces               []string
	androidTunName             string
	defaultInterface           *control.Interface
	isExpensive                bool
	isConstrained              bool
	defaultDNSServers          []string
	defaultInterfaceGeneration uint64
	defaultInterfaceRetry      *time.Timer
	lastNetworkPath            string
}

func (m *platformDefaultInterfaceMonitor) bind(manager adapter.NetworkManager) error {
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	if m.networkManager != nil || m.sealed {
		return E.New("platform: interface monitor already bound or closed")
	}
	m.networkManager = manager
	return nil
}

func (w *platformInterfaceWrapper) monitorSnapshot() (*control.Interface, bool, bool) {
	w.monitorAccess.Lock()
	defer w.monitorAccess.Unlock()
	m := w.activeMonitor
	if m == nil {
		return nil, false, false
	}
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	return m.defaultInterface, m.isExpensive, m.isConstrained
}

func (m *platformDefaultInterfaceMonitor) Start() error {
	w := m.platform
	// Publish and seal use the same lock order. A Close racing Start cannot
	// leave a sealed monitor as the active projection. No platform call is locked.
	w.monitorAccess.Lock()
	m.defaultInterfaceAccess.Lock()
	if m.sealed || m.networkManager == nil || m.identity == "" {
		m.defaultInterfaceAccess.Unlock()
		w.monitorAccess.Unlock()
		return E.New("platform: interface monitor is closed or unbound")
	}
	if m.started {
		m.defaultInterfaceAccess.Unlock()
		w.monitorAccess.Unlock()
		return nil
	}
	m.started = true
	w.activeMonitor = m
	m.defaultInterfaceAccess.Unlock()
	w.monitorAccess.Unlock()
	err := w.iif.StartDefaultInterfaceMonitor(m)
	if err != nil {
		// Revoke partial platform publication; preserve the original start error.
		_ = m.Close()
	}
	return err
}

func (m *platformDefaultInterfaceMonitor) Close() error {
	w := m.platform
	w.monitorAccess.Lock()
	m.defaultInterfaceAccess.Lock()
	if m.sealed {
		err := m.closeError
		m.defaultInterfaceAccess.Unlock()
		w.monitorAccess.Unlock()
		return err
	}
	m.sealed = true
	if m.defaultInterfaceRetry != nil {
		m.defaultInterfaceRetry.Stop()
		m.defaultInterfaceRetry = nil
	}
	if w.activeMonitor == m {
		w.activeMonitor = nil
	}
	m.defaultInterfaceAccess.Unlock()
	w.monitorAccess.Unlock()
	// Even an unstarted monitor must publish its native revocation to Kotlin.
	// Do not join: a delivery callback can call Close itself.
	err := w.iif.CloseDefaultInterfaceMonitor(m)
	m.defaultInterfaceAccess.Lock()
	if m.closeError == nil {
		m.closeError = err
	}
	m.defaultInterfaceAccess.Unlock()
	return err
}

func (m *platformDefaultInterfaceMonitor) beginUpdateLocked() adapter.NetworkManager {
	if m.sealed || !m.started || m.networkManager == nil {
		return nil
	}
	m.inFlight++
	return m.networkManager
}

func (m *platformDefaultInterfaceMonitor) finishUpdate() {
	m.defaultInterfaceAccess.Lock()
	m.inFlight--
	m.defaultInterfaceAccess.Unlock()
}

// Reports target a shared CommandServer recorder. Linearize these small local
// writes before successor publication; never read a current recorder after an
// old UpdateInterfaces/platform stack resumes.
func (m *platformDefaultInterfaceMonitor) report(update func(*powerreport.Recorder)) {
	w := m.platform
	w.monitorAccess.Lock()
	defer w.monitorAccess.Unlock()
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	if w.activeMonitor != m || m.sealed || w.powerManager == nil {
		return
	}
	if recorder := w.powerManager.Recorder(); recorder != nil {
		update(recorder)
	}
}

func (m *platformDefaultInterfaceMonitor) DefaultInterface() *control.Interface {
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	return m.defaultInterface
}

func (m *platformDefaultInterfaceMonitor) OverrideAndroidVPN() bool {
	return false
}

func (m *platformDefaultInterfaceMonitor) AndroidVPNEnabled() bool {
	return false
}

func (m *platformDefaultInterfaceMonitor) RegisterCallback(callback tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	return m.callbacks.PushBack(callback)
}

func (m *platformDefaultInterfaceMonitor) UnregisterCallback(element *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	m.callbacks.Remove(element)
}

func (m *platformDefaultInterfaceMonitor) UpdateNetworkPath(networkPath string) {
	m.defaultInterfaceAccess.Lock()
	if m.beginUpdateLocked() == nil {
		m.defaultInterfaceAccess.Unlock()
		return
	}
	defer m.finishUpdate()
	changed := networkPath != m.lastNetworkPath
	m.lastNetworkPath = networkPath
	m.defaultInterfaceAccess.Unlock()
	if changed {
		m.logger.Debug("updated network path: ", networkPath)
	}
	m.report(func(recorder *powerreport.Recorder) { recorder.UpdateNetworkPath(networkPath) })
}

func (m *platformDefaultInterfaceMonitor) UpdateDefaultInterface(interfaceName string, interfaceIndex32 int32, isExpensive bool, isConstrained bool) {
	m.defaultInterfaceAccess.Lock()
	manager := m.beginUpdateLocked()
	if manager == nil {
		m.defaultInterfaceAccess.Unlock()
		return
	}
	m.defaultInterfaceGeneration++
	generation := m.defaultInterfaceGeneration
	m.isExpensive = isExpensive
	m.isConstrained = isConstrained
	if m.defaultInterfaceRetry != nil {
		m.defaultInterfaceRetry.Stop()
		m.defaultInterfaceRetry = nil
	}
	m.defaultInterfaceAccess.Unlock()

	runUpdate := func() {
		defer m.finishUpdate()
		m.report(func(recorder *powerreport.Recorder) {
			if generation != m.defaultInterfaceGeneration {
				return
			}
			networkType := interfaceName
			if interfaceIndex32 == -1 {
				networkType = "none"
			} else {
				if isExpensive {
					networkType += ",expensive"
				}
				if isConstrained {
					networkType += ",constrained"
				}
			}
			recorder.UpdateNetworkType(networkType)
		})
		m.updateDefaultInterface(manager, generation, interfaceName, int(interfaceIndex32), 10)
	}
	if sFixAndroidStack {
		// Admission precedes the worker. Its actual exit owns the return count.
		done := make(chan struct{})
		go func() {
			defer close(done)
			runUpdate()
		}()
		<-done
	} else {
		runUpdate()
	}
}

func (m *platformDefaultInterfaceMonitor) updateDefaultInterface(manager adapter.NetworkManager, generation uint64, interfaceName string, interfaceIndex int, retries int) {
	isCurrent := func() bool {
		m.defaultInterfaceAccess.Lock()
		defer m.defaultInterfaceAccess.Unlock()
		return !m.sealed && generation == m.defaultInterfaceGeneration
	}
	if err := manager.UpdateInterfacesIfCurrent(isCurrent); err != nil {
		m.logger.Error(E.Cause(err, "update interfaces"))
	}
	if !isCurrent() {
		return
	}
	var newInterface *control.Interface
	if interfaceIndex != -1 {
		// ByIndex can refresh the finder itself on a miss. Read the snapshot
		// so an obsolete lookup cannot write outside the guarded refresh.
		interfaces := manager.InterfaceFinder().Interfaces()
		index := slices.IndexFunc(interfaces, func(iface control.Interface) bool { return iface.Index == interfaceIndex })
		if index == -1 {
			if retries > 0 {
				m.defaultInterfaceAccess.Lock()
				if !m.sealed && generation == m.defaultInterfaceGeneration {
					// The notification can arrive before the interface list catches up.
					m.defaultInterfaceRetry = time.AfterFunc(100*time.Millisecond, func() {
						m.defaultInterfaceAccess.Lock()
						if generation != m.defaultInterfaceGeneration || m.beginUpdateLocked() == nil {
							m.defaultInterfaceAccess.Unlock()
							return
						}
						m.defaultInterfaceRetry = nil
						m.defaultInterfaceAccess.Unlock()
						defer m.finishUpdate()
						m.updateDefaultInterface(manager, generation, interfaceName, interfaceIndex, retries-1)
					})
				}
				m.defaultInterfaceAccess.Unlock()
				return
			}
			m.logger.Error("default interface is not visible: ", interfaceName, ", index ", interfaceIndex)
			return
		}
		newInterface = &interfaces[index]
	}
	var dnsServers []string
	// Darwin's local DNS source owns DNS-only watching and resolver selection.
	// Android still feeds resolver changes through its platform interface updates.
	if newInterface != nil && !C.IsDarwin {
		dnsServers = append([]string(nil), common.Find(manager.NetworkInterfaces(), func(it adapter.NetworkInterface) bool {
			return it.Index == newInterface.Index
		}).DNSServers...)
	}
	m.publishDefaultInterface(generation, newInterface, dnsServers)
}

func (m *platformDefaultInterfaceMonitor) publishDefaultInterface(generation uint64, newInterface *control.Interface, dnsServers []string) {
	m.defaultInterfaceAccess.Lock()
	if m.sealed || generation != m.defaultInterfaceGeneration {
		m.defaultInterfaceAccess.Unlock()
		return
	}
	oldDNSServers := m.defaultDNSServers
	m.defaultDNSServers = dnsServers
	oldInterface := m.defaultInterface
	m.defaultInterface = newInterface
	changed := newInterface == nil || tun.InterfaceChanged(oldInterface, newInterface) || !slices.Equal(oldDNSServers, dnsServers)
	var callbacks []tun.DefaultInterfaceUpdateCallback
	if changed {
		callbacks = m.callbacks.Array()
	}
	m.defaultInterfaceAccess.Unlock()
	for _, callback := range callbacks {
		callback(newInterface, 0)
	}
}

func (m *platformDefaultInterfaceMonitor) RegisterMyInterface(interfaceName string) {
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	m.myInterfaces = append(m.myInterfaces, interfaceName)
}

func (m *platformDefaultInterfaceMonitor) MyInterfaces() []string {
	m.defaultInterfaceAccess.Lock()
	defer m.defaultInterfaceAccess.Unlock()
	interfaces := slices.Clone(m.myInterfaces)
	if m.androidTunName != "" && !slices.Contains(interfaces, m.androidTunName) {
		interfaces = append(interfaces, m.androidTunName)
	}
	return interfaces
}

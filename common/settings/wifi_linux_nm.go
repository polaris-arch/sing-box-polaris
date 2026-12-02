//go:build linux

package settings

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/godbus/dbus/v5"
)

type networkManagerMonitor struct {
	conn     *dbus.Conn
	callback func(context.Context)
	cancel   context.CancelFunc
}

func newNetworkManagerMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	return &networkManagerMonitor{conn: conn, callback: callback}, nil
}

func (m *networkManagerMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	const (
		nmService  = "org.freedesktop.NetworkManager"
		properties = "org.freedesktop.DBus.Properties"
		device     = nmService + ".Device"
		wireless   = device + ".Wireless"
		wifiType   = 2 // NM_DEVICE_TYPE_WIFI
		station    = 2 // NM_802_11_MODE_INFRA

		disconnected = 30 // NM_DEVICE_STATE_*
		ipConfig     = 70
		ipCheck      = 80
		secondaries  = 90
		activated    = 100
	)
	nmObj := m.conn.Object(nmService, "/org/freedesktop/NetworkManager")
	var devices []dbus.ObjectPath
	if err := nmObj.CallWithContext(ctx, nmService+".GetDevices", dbus.FlagNoAutoStart).Store(&devices); err != nil {
		return adapter.WIFIState{}
	}

	state := adapter.WIFIState{SSIDComplete: true}
	managedWIFI := make(map[string]bool)
	for _, path := range devices {
		obj := m.conn.Object(nmService, path)
		var deviceProps map[string]dbus.Variant
		if err := obj.CallWithContext(ctx, properties+".GetAll", dbus.FlagNoAutoStart, device).Store(&deviceProps); err != nil {
			state.SSIDComplete = false
			continue
		}
		deviceType, known := deviceProps["DeviceType"].Value().(uint32)
		if !known || deviceType == 0 {
			state.SSIDComplete = false
			continue
		}
		if deviceType != wifiType {
			continue
		}
		managed, _ := deviceProps["Managed"].Value().(bool)
		if !managed {
			// Another supplicant may own an unmanaged interface.
			state.SSIDComplete = false
			continue
		}

		name, _ := deviceProps["Interface"].Value().(string)
		managedWIFI[name] = true
		deviceState, _ := deviceProps["State"].Value().(uint32)
		switch deviceState {
		case disconnected:
			continue
		case ipConfig, ipCheck, secondaries, activated:
			// NetworkManager can expose a profile-derived AP while preparing
			// or authenticating. IP_CONFIG follows completed association and
			// does not require IP addresses or the default route.
		default:
			// UNAVAILABLE can also mean NetworkManager lacks a supplicant.
			state.SSIDComplete = false
			continue
		}

		var wirelessProps map[string]dbus.Variant
		if err := obj.CallWithContext(ctx, properties+".GetAll", dbus.FlagNoAutoStart, wireless).Store(&wirelessProps); err != nil {
			state.SSIDComplete = false
			continue
		}
		apPath, _ := wirelessProps["ActiveAccessPoint"].Value().(dbus.ObjectPath)
		mode, _ := wirelessProps["Mode"].Value().(uint32)
		if mode == 0 {
			state.SSIDComplete = false
			continue
		}
		if mode != station {
			continue
		}
		if apPath == "" || apPath == "/" {
			state.SSIDComplete = false
			continue
		}

		var apProps map[string]dbus.Variant
		ap := m.conn.Object(nmService, apPath)
		if err := ap.CallWithContext(ctx, properties+".GetAll", dbus.FlagNoAutoStart, nmService+".AccessPoint").Store(&apProps); err != nil {
			state.SSIDComplete = false
			continue
		}
		ssid, _ := apProps["Ssid"].Value().([]byte)
		if len(ssid) == 0 {
			state.SSIDComplete = false
			continue
		}
		bssid, _ := apProps["HwAddress"].Value().(string)
		addWIFIAssociation(&state, string(ssid), strings.ToUpper(strings.ReplaceAll(bssid, ":", "")))
	}
	state.SSIDComplete = state.SSIDComplete && coversLinuxWIFIDevices(managedWIFI)
	return state
}

// NetworkManager can omit a wireless interface it does not support. The
// kernel inventory is only a completeness check, never an SSID source.
func coversLinuxWIFIDevices(managed map[string]bool) bool {
	const directory = "/sys/class/net"
	interfaces, err := os.ReadDir(directory)
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		if managed[iface.Name()] {
			continue
		}
		for _, attribute := range []string{"phy80211", "wireless"} {
			if _, err := os.Lstat(filepath.Join(directory, iface.Name(), attribute)); !os.IsNotExist(err) {
				return false
			}
		}
	}
	return true
}

func (m *networkManagerMonitor) Start() error {
	var err error
	m.cancel, err = watchWIFIDBus(m.conn, "org.freedesktop.NetworkManager", m.callback, func(name string) bool {
		return name == "org.freedesktop.DBus.Properties.PropertiesChanged" ||
			name == "org.freedesktop.NetworkManager.DeviceAdded" || name == "org.freedesktop.NetworkManager.DeviceRemoved"
	})
	return err
}

func (m *networkManagerMonitor) Close() error {
	if m.cancel != nil {
		m.cancel()
	}
	return m.conn.Close()
}

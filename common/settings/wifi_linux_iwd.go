//go:build linux

package settings

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/godbus/dbus/v5"
)

type iwdMonitor struct {
	conn     *dbus.Conn
	callback func(context.Context)
	cancel   context.CancelFunc
}

func newIWDMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	return &iwdMonitor{conn: conn, callback: callback}, nil
}

func (m *iwdMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	iwdObj := m.conn.Object("net.connman.iwd", "/")
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	err := iwdObj.CallWithContext(ctx, "org.freedesktop.DBus.ObjectManager.GetManagedObjects", dbus.FlagNoAutoStart).Store(&objects)
	if err != nil {
		return adapter.WIFIState{}
	}

	var snapshot adapter.WIFIState
	for _, path := range slices.Sorted(maps.Keys(objects)) {
		interfaces := objects[path]
		stationProps, hasStation := interfaces["net.connman.iwd.Station"]
		if !hasStation {
			continue
		}

		stateVariant, hasState := stationProps["State"]
		if !hasState {
			continue
		}
		state, ok := stateVariant.Value().(string)
		if !ok || state != "connected" {
			continue
		}

		connectedNetworkVariant, hasNetwork := stationProps["ConnectedNetwork"]
		if !hasNetwork {
			continue
		}
		networkPath, ok := connectedNetworkVariant.Value().(dbus.ObjectPath)
		if !ok || networkPath == "/" {
			continue
		}

		networkInterfaces, hasNetworkPath := objects[networkPath]
		if !hasNetworkPath {
			continue
		}

		networkProps, hasNetworkInterface := networkInterfaces["net.connman.iwd.Network"]
		if !hasNetworkInterface {
			continue
		}

		nameVariant, hasName := networkProps["Name"]
		if !hasName {
			continue
		}
		ssid, ok := nameVariant.Value().(string)
		if !ok {
			continue
		}

		bssPath, _ := stationProps["ConnectedAccessPoint"].Value().(dbus.ObjectPath)
		bssid, _ := objects[bssPath]["net.connman.iwd.BasicServiceSet"]["Address"].Value().(string)
		addWIFIAssociation(&snapshot, ssid, strings.ToUpper(strings.ReplaceAll(bssid, ":", "")))
	}

	return snapshot
}

func (m *iwdMonitor) Start() error {
	var err error
	m.cancel, err = watchWIFIDBus(m.conn, "net.connman.iwd", m.callback, func(name string) bool {
		return name == "org.freedesktop.DBus.Properties.PropertiesChanged" ||
			name == "org.freedesktop.DBus.ObjectManager.InterfacesRemoved" || name == "org.freedesktop.DBus.ObjectManager.InterfacesAdded"
	})
	return err
}

func (m *iwdMonitor) Close() error {
	if m.cancel != nil {
		m.cancel()
	}
	return m.conn.Close()
}

//go:build linux

package settings

import (
	"context"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/godbus/dbus/v5"
)

type connmanMonitor struct {
	conn     *dbus.Conn
	callback func(context.Context)
	cancel   context.CancelFunc
}

func newConnManMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	return &connmanMonitor{conn: conn, callback: callback}, nil
}

func (m *connmanMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	cmObj := m.conn.Object("net.connman", "/")
	var services []struct {
		Path       dbus.ObjectPath
		Properties map[string]dbus.Variant
	}
	err := cmObj.CallWithContext(ctx, "net.connman.Manager.GetServices", dbus.FlagNoAutoStart).Store(&services)
	if err != nil {
		return adapter.WIFIState{}
	}

	var snapshot adapter.WIFIState
	for _, service := range services {
		serviceProps := service.Properties

		typeVariant, hasType := serviceProps["Type"]
		if !hasType {
			continue
		}
		serviceType, ok := typeVariant.Value().(string)
		if !ok || serviceType != "wifi" {
			continue
		}

		stateVariant, hasState := serviceProps["State"]
		if !hasState {
			continue
		}
		state, ok := stateVariant.Value().(string)
		if !ok || (state != "online" && state != "ready") {
			continue
		}

		nameVariant, hasName := serviceProps["Name"]
		if !hasName {
			continue
		}
		ssid, ok := nameVariant.Value().(string)
		if !ok || ssid == "" {
			continue
		}

		bssid, _ := serviceProps["BSSID"].Value().(string)
		addWIFIAssociation(&snapshot, ssid, strings.ToUpper(strings.ReplaceAll(bssid, ":", "")))
	}

	return snapshot
}

func (m *connmanMonitor) Start() error {
	var err error
	m.cancel, err = watchWIFIDBus(m.conn, "net.connman", m.callback, func(name string) bool {
		return name == "net.connman.Service.PropertyChanged" || name == "net.connman.Manager.ServicesChanged"
	})
	return err
}

func (m *connmanMonitor) Close() error {
	if m.cancel != nil {
		m.cancel()
	}
	return m.conn.Close()
}

package settings

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/godbus/dbus/v5"
)

type LinuxWIFIMonitor struct {
	monitors []WIFIMonitor
}

func NewWIFIMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	monitors := []func(func(context.Context)) (WIFIMonitor, error){
		newNetworkManagerMonitor,
		newIWDMonitor,
		newWpaSupplicantMonitor,
		newConnManMonitor,
	}
	m := &LinuxWIFIMonitor{}
	for _, factory := range monitors {
		monitor, err := factory(callback)
		if err == nil {
			m.monitors = append(m.monitors, monitor)
		}
	}
	return m, nil
}

func (m *LinuxWIFIMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	state := m.monitors[0].ReadWIFIState(ctx)
	if state.SSIDComplete {
		return state
	}
	for _, monitor := range m.monitors[1:] {
		next := monitor.ReadWIFIState(ctx)
		addWIFIAssociation(&state, next.SSID, next.BSSID)
		for name := range next.SSIDs() {
			state = state.WithSSID(name)
		}
	}
	return state
}

func (m *LinuxWIFIMonitor) Start() error {
	var errors []error
	for _, monitor := range m.monitors {
		errors = append(errors, monitor.Start())
	}
	return E.Errors(errors...)
}

func (m *LinuxWIFIMonitor) Close() error {
	var errors []error
	for _, monitor := range m.monitors {
		errors = append(errors, monitor.Close())
	}
	return E.Errors(errors...)
}

func watchWIFIDBus(conn *dbus.Conn, service string, callback func(context.Context), relevant func(string) bool) (context.CancelFunc, error) {
	if callback == nil {
		return nil, nil
	}
	signals := make(chan *dbus.Signal, 10)
	conn.Signal(signals)
	if err := conn.AddMatchSignal(dbus.WithMatchSender(service)); err != nil {
		conn.RemoveSignal(signals)
		return nil, err
	}
	if err := conn.AddMatchSignal(
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, service),
	); err != nil {
		conn.RemoveSignal(signals)
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer conn.RemoveSignal(signals)
		for {
			select {
			case <-ctx.Done():
				return
			case signal, open := <-signals:
				if !open {
					return
				}
				if signal.Name == "org.freedesktop.DBus.NameOwnerChanged" || relevant(signal.Name) {
					callback(ctx)
				}
			}
		}
	}()
	return cancel, nil
}

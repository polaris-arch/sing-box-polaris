//go:build windows

package settings

import (
	"context"
	"fmt"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/winwlanapi"

	"golang.org/x/sys/windows"
)

// WLAN_NOTIFICATION_ACM interface arrival/removal.
const (
	notificationACMInterfaceArrival = 13
	notificationACMInterfaceRemoval = 14
)

type windowsWIFIMonitor struct {
	handle   windows.Handle
	callback func(context.Context)
	cancel   context.CancelFunc
	done     chan struct{}
}

func NewWIFIMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	handle, err := winwlanapi.OpenHandle()
	if err != nil {
		return nil, err
	}

	return &windowsWIFIMonitor{
		handle:   handle,
		callback: callback,
	}, nil
}

func (m *windowsWIFIMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	interfaces, err := winwlanapi.EnumInterfaces(m.handle)
	if err != nil {
		return adapter.WIFIState{}
	}

	state := adapter.WIFIState{SSIDComplete: true}
	for _, iface := range interfaces {
		switch iface.InterfaceState {
		case winwlanapi.InterfaceStateConnected:
		case winwlanapi.InterfaceStateDisconnected, winwlanapi.InterfaceStateAdHocNetworkFormed:
			continue
		default:
			state.SSIDComplete = false
			continue
		}

		guid := iface.InterfaceGUID
		attrs, err := winwlanapi.QueryCurrentConnection(m.handle, &guid)
		if err != nil || attrs.InterfaceState != winwlanapi.InterfaceStateConnected {
			// Windows can deny the current association when location consent is
			// unavailable. Do not fall back to a saved network or profile name.
			state.SSIDComplete = false
			continue
		}

		ssidLength := attrs.AssociationAttributes.SSID.Length
		if ssidLength == 0 || ssidLength > winwlanapi.Dot11SSIDMaxLength {
			state.SSIDComplete = false
			continue
		}

		ssid := string(attrs.AssociationAttributes.SSID.SSID[:ssidLength])
		bssid := formatBSSID(attrs.AssociationAttributes.BSSID)

		addWIFIAssociation(&state, ssid, bssid)
	}

	return state
}

func formatBSSID(mac winwlanapi.Dot11MacAddress) string {
	return fmt.Sprintf("%02X%02X%02X%02X%02X%02X",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

func (m *windowsWIFIMonitor) Start() error {
	if m.callback == nil {
		return nil
	}

	changes := make(chan struct{}, 1)
	notify := func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	}
	callbackFunc := func(data *winwlanapi.NotificationData, callbackContext uintptr) uintptr {
		if data.NotificationSource != winwlanapi.NotificationSourceACM {
			return 0
		}
		switch data.NotificationCode {
		case winwlanapi.NotificationACMConnectionComplete,
			winwlanapi.NotificationACMDisconnected,
			notificationACMInterfaceArrival, notificationACMInterfaceRemoval:
			notify()
		}
		return 0
	}

	callbackPointer := syscall.NewCallback(callbackFunc)

	err := winwlanapi.RegisterNotification(m.handle, winwlanapi.NotificationSourceACM, callbackPointer, 0)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.done = make(chan struct{})
	go func() {
		defer close(m.done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-changes:
				m.callback(ctx)
			}
		}
	}()
	return nil
}

func (m *windowsWIFIMonitor) Close() error {
	if m.cancel != nil {
		winwlanapi.UnregisterNotification(m.handle)
		m.cancel()
		<-m.done
	}
	return winwlanapi.CloseHandle(m.handle)
}

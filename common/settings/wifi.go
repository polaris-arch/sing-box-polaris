package settings

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
)

func addWIFIAssociation(state *adapter.WIFIState, ssid, bssid string) {
	if state.SSID == "" && state.BSSID == "" {
		state.SSID, state.BSSID = ssid, bssid
	} else {
		*state = state.WithSSID(ssid)
	}
}

type WIFIMonitor interface {
	ReadWIFIState(ctx context.Context) adapter.WIFIState
	Start() error
	Close() error
}

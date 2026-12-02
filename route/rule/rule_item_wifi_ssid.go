package rule

import (
	"strings"

	"github.com/sagernet/sing-box/adapter"
	F "github.com/sagernet/sing/common/format"
)

var _ RuleItem = (*WIFISSIDItem)(nil)

type WIFISSIDItem struct {
	canaryDomain   string
	ssidList       []string
	ssidMap        map[string]bool
	networkManager adapter.NetworkManager
	bssid          *WIFIBSSIDItem
}

func NewWIFISSIDItem(networkManager adapter.NetworkManager, ssidList []string) *WIFISSIDItem {
	ssidMap := make(map[string]bool)
	for _, ssid := range ssidList {
		if ssid != "" {
			ssidMap[ssid] = true
		}
	}
	return &WIFISSIDItem{
		ssidList:       ssidList,
		ssidMap:        ssidMap,
		networkManager: networkManager,
	}
}

func (r *WIFISSIDItem) withBSSIDs(bssids []string) *WIFISSIDItem {
	if len(bssids) != 0 {
		r.bssid = NewWIFIBSSIDItem(r.networkManager, bssids)
	}
	return r
}

func (r *WIFISSIDItem) Match(metadata *adapter.InboundContext) bool {
	state := r.networkManager.WIFIState()
	if r.bssid != nil {
		// Both conditions describe the same legacy primary association.
		return state.SSID != "" && state.BSSID != "" && r.ssidMap[state.SSID] && r.bssid.bssidMap[state.BSSID]
	}
	for ssid := range state.SSIDs() {
		if r.ssidMap[ssid] {
			return true
		}
	}
	if r.canaryDomain != "" && metadata.NetworkCanary && metadata.Domain == r.canaryDomain {
		metadata.NetworkCanarySSIDConfirmed = state.SSIDComplete
	}
	return false
}

func (r *WIFISSIDItem) String() string {
	var name string
	if len(r.ssidList) == 1 {
		name = F.ToString("wifi_ssid=", r.ssidList[0])
	} else {
		name = F.ToString("wifi_ssid=[", strings.Join(r.ssidList, " "), "]")
	}
	if r.bssid != nil {
		return name + " " + r.bssid.String()
	}
	return name
}

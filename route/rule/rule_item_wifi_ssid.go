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

func (r *WIFISSIDItem) Match(metadata *adapter.InboundContext) bool {
	state := r.networkManager.WIFIState()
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
	if len(r.ssidList) == 1 {
		return F.ToString("wifi_ssid=", r.ssidList[0])
	}
	return F.ToString("wifi_ssid=[", strings.Join(r.ssidList, " "), "]")
}

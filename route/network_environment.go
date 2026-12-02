package route

import (
	"encoding/binary"
	"hash/fnv"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
)

func (r *NetworkManager) NetworkEnvironment() uint64 {
	return r.networkEnvironmentFor(r.WIFIState())
}

func (r *NetworkManager) networkEnvironmentFor(wifi adapter.WIFIState) uint64 {
	r.stateAccess.RLock()
	gateway, gatewayMAC := r.environmentGateway, r.environmentGatewayMAC
	r.stateAccess.RUnlock()
	return networkEnvironmentHash(gateway, gatewayMAC, wifi)
}

func (r *NetworkManager) postUpdateNetworkEnvironment() {
	r.environmentUpdateAccess.Lock()
	defer r.environmentUpdateAccess.Unlock()
	if r.environmentUpdateTimer == nil {
		r.environmentUpdateTimer = time.AfterFunc(time.Second, r.updateNetworkEnvironment)
	} else {
		r.environmentUpdateTimer.Reset(time.Second)
	}
}

func (r *NetworkManager) updateNetworkEnvironment() {
	wifi := r.WIFIState()
	r.environmentUpdateAccess.Lock()
	defer r.environmentUpdateAccess.Unlock()
	if r.environmentUpdateTimer != nil {
		r.environmentUpdateTimer.Stop()
	}
	var defaultInterface *adapter.NetworkInterface
	if r.interfaceMonitor != nil {
		defaultInterface = r.DefaultNetworkInterface()
	}
	var gateway, gatewayMAC string
	if defaultInterface != nil {
		gateways := defaultInterface.Gateways
		if len(gateways) == 0 {
			gateways = systemGateways(defaultInterface.Interface.Index)
		}
		gateways = common.Uniq(gateways)
		slices.SortFunc(gateways, netip.Addr.Compare)
		if len(gateways) > 0 {
			gateway = "gateway " + formatEnvironmentValues(common.Map(gateways, netip.Addr.String))
		}
		if len(gateways) > 0 && !wifi.HasSSID() {
			hardwareAddresses := systemNeighborHardwareAddresses(defaultInterface.Interface.Index, gateways)
			var hardwareStrings []string
			for _, gateway := range gateways {
				hardwareAddress := hardwareAddresses[gateway]
				if len(hardwareAddress) > 0 {
					hardwareStrings = append(hardwareStrings, hardwareAddress.String())
				}
			}
			if len(hardwareStrings) > 0 {
				gatewayMAC = "gateway_mac " + formatEnvironmentValues(hardwareStrings)
			}
		}
	}
	environmentHash := networkEnvironmentHash(gateway, gatewayMAC, wifi)
	r.stateAccess.Lock()
	changed := environmentHash != r.networkEnvironment
	r.networkEnvironment = environmentHash
	r.environmentGateway, r.environmentGatewayMAC = gateway, gatewayMAC
	r.stateAccess.Unlock()
	if changed {
		r.logger.Info("updated network environment")
		r.FlushSystemDNSCache()
	}
}

func networkEnvironmentHash(gateway, gatewayMAC string, wifi adapter.WIFIState) uint64 {
	if gateway == "" && gatewayMAC == "" && !wifi.HasSSID() {
		return 0
	}
	digest := fnv.New64a()
	write := func(value string) {
		digest.Write([]byte(value))
		digest.Write([]byte{0})
	}
	if gateway != "" {
		write(gateway)
	}
	if wifi.SSID != "" {
		// Keep the previous cache key for one legacy association.
		write("ssid " + wifi.SSID)
	}
	for ssid := range wifi.SSIDs() {
		if ssid != wifi.SSID {
			var length [8]byte
			binary.BigEndian.PutUint64(length[:], uint64(len(ssid)))
			digest.Write([]byte("ssid+"))
			digest.Write(length[:])
			digest.Write([]byte(ssid))
		}
	}
	if !wifi.HasSSID() && gatewayMAC != "" {
		write(gatewayMAC)
	}
	return digest.Sum64()
}

func formatEnvironmentValues(values []string) string {
	if len(values) == 1 {
		return values[0]
	}
	return "[" + strings.Join(values, " ") + "]"
}

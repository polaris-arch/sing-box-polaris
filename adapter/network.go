package adapter

import (
	"context"
	"encoding/hex"
	"iter"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
)

type NetworkManager interface {
	Lifecycle
	Initialize(ruleSets []RuleSet)
	InterfaceFinder() control.InterfaceFinder
	UpdateInterfaces() error
	// UpdateInterfacesIfCurrent checks the platform notification before publishing a refreshed interface list.
	UpdateInterfacesIfCurrent(isCurrent func() bool) error
	DefaultNetworkInterface() *NetworkInterface
	NetworkInterfaces() []NetworkInterface
	NetworkEnvironment() uint64
	AutoDetectInterface() bool
	AutoDetectInterfaceFunc() control.Func
	ProtectFunc() control.Func
	DefaultOptions() NetworkOptions
	RegisterAutoRedirectOutputMark(mark uint32) error
	AutoRedirectOutputMark() uint32
	AutoRedirectOutputMarkFunc() control.Func
	RegisterBridgeInterface(interfaceName string)
	BridgeInterfaces() []string
	RegisterHostPort(port tun.RoutedPort)
	HostPort() tun.RoutedPort
	NetworkMonitor() tun.NetworkUpdateMonitor
	InterfaceMonitor() tun.DefaultInterfaceMonitor
	PackageManager() tun.PackageManager
	NeedWIFIState() bool
	WIFIState() WIFIState
	UpdateWIFIState(ctx context.Context)
	ResetNetwork(ctx context.Context)
	FlushSystemDNSCache()
	ReleaseMemory(ctx context.Context)
}

type NetworkOptions struct {
	BindInterface        string
	RoutingMark          uint32
	DomainResolver       string
	DomainResolveOptions DNSQueryOptions
	NetworkStrategy      *C.NetworkStrategy
	NetworkType          []C.InterfaceType
	FallbackNetworkType  []C.InterfaceType
	FallbackDelay        time.Duration
}

type InterfaceUpdateListener interface {
	InterfaceUpdated(ctx context.Context)
}

type SystemDNSCacheFlusher interface {
	FlushSystemDNSCache()
}

type WIFIState struct {
	SSID         string
	BSSID        string
	SSIDComplete bool // The platform could observe every current association.
	ssids        []string
}

// WithSSID adds a known association name without changing the legacy SSID/BSSID pair.
func (s WIFIState) WithSSID(ssid string) WIFIState {
	if ssid == "" || ssid == s.SSID {
		return s
	}
	index, exists := slices.BinarySearch(s.ssids, ssid)
	if !exists {
		// A previously published state may still share the original slice.
		s.ssids = slices.Insert(slices.Clip(s.ssids), index, ssid)
	}
	return s
}

func (s WIFIState) HasSSID() bool {
	return s.SSID != "" || len(s.ssids) != 0
}

func (s WIFIState) SSIDs() iter.Seq[string] {
	return func(yield func(string) bool) {
		if s.SSID != "" && !yield(s.SSID) {
			return
		}
		for _, ssid := range s.ssids {
			if !yield(ssid) {
				return
			}
		}
	}
}

func (s WIFIState) Equal(other WIFIState) bool {
	return s.SSID == other.SSID && s.BSSID == other.BSSID && s.SSIDComplete == other.SSIDComplete && slices.Equal(s.ssids, other.ssids)
}

func NormalizeWIFIBSSID(bssid string) string {
	bssid = strings.TrimSpace(bssid)
	if bssid == "" {
		return ""
	}
	parsed, err := net.ParseMAC(bssid)
	if err == nil && len(parsed) == 6 {
		return parsed.String()
	}
	if len(bssid) == 12 {
		decoded, err := hex.DecodeString(bssid)
		if err == nil {
			return net.HardwareAddr(decoded).String()
		}
	}
	return bssid
}

type NetworkInterface struct {
	control.Interface
	Type             C.InterfaceType
	DNSServers       []string
	DNSSearchDomains []string
	Gateways         []netip.Addr
	Expensive        bool
	Constrained      bool
}

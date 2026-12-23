package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"

	googlenft "github.com/google/nftables"
	"golang.org/x/sys/unix"
)

type autoRedirect struct {
	closeAccess sync.Mutex
	nftAccess   sync.Mutex
	nftConn     *nftables.Conn
	nftClosed   bool
	// The reclassified neighbors, written back into the sets with each
	// table, by their 16-byte address: the joined ones and the left ones.
	joinedAddresses map[string]reclassifiedNeighbor
	leftAddresses   map[string]reclassifiedNeighbor
	// NFT tables are owned by a lasting socket; attempt flags only gate other cleanup.
	firewallSetupAttempted       atomic.Bool
	fw4RulesPath                 string
	fw4RulesRemoved              bool
	redirectRoutesSetupAttempted atomic.Bool
	vpnServiceSetupAttempted     atomic.Bool
	bypassRouteSetupAttempted    atomic.Bool
	tunOptions                   *Options
	ctx                          context.Context
	handler                      AutoRedirectHandler
	logger                       logger.Logger
	tableName                    string
	networkMonitor               NetworkUpdateMonitor
	ownedNetworkMonitor          bool
	networkListener              *list.Element[NetworkUpdateCallback]
	interfaceListener            *list.Element[DefaultInterfaceUpdateCallback]
	interfaceFinder              control.InterfaceFinder
	localAddresses               []netip.Prefix
	customRedirectPortFunc       func() int
	customRedirectPort           int
	customRedirectListenerFD     func() (int, error)
	customRedirectTransparent    bool
	routeAddressSet              func() ([]netip.Prefix, []netip.Prefix, error)
	bypassRouteTableIndex        int
	bypassRouteAccess            sync.Mutex
	bypassRouteActive            bool
	bypassOwned                  bypassOwner
	bypassRouteDportUnsupported  bool
	bypassAddresses              routeAddresses
	redirectServer               *RedirectServer
	enableIPv4                   bool
	enableIPv6                   bool
	iptablesPath                 string
	ip6tablesPath                string
	useNFTables                  bool
	preroutingReject             bool
	fibAddrType                  bool
	androidVPNService            bool
	nfqueueHandler               *nfqueueHandler
	iptablesReceipts             []iptablesReceipt
	iptablesLocalDirty           bool
	iptablesClosed               bool
	iptablesAccess               sync.Mutex
	iptablesLocalChains          []iptablesLocalChain
	redirectRouteTableIndex      int
	tproxyRouteTableIndex        int
	redirectRouteAccess          sync.Mutex
	redirectRoutesActive         bool
	redirectOwnedRoutes          ownedLinuxRoutes
	redirectOwnedRules           ownedLinuxRules
	keepRedirectRoutes           bool
	tunFallbackIPv4              *netlink.Route
	tunFallbackIPv6              *netlink.Route
	androidVPNServiceRuleAccess  sync.Mutex
	androidVPNServiceRules       []*netlink.Rule
	androidVPNServiceRulesActive bool
	androidIngressDiscardValues  map[netip.Addr]ingressDiscardReceipt
	dockerFirewallAccess         sync.Mutex
	dockerFirewallClosed         bool
	dockerFirewallState          dockerFirewallState
	dockerFirewallMonitor        *googlenft.Conn
	dockerFirewallDone           chan struct{}
	outputMarkMask               uint32
	androidMarkMask              uint32
	ctMarkMask                   uint32
	tunFlowMark                  uint32
	tproxyMark                   uint32
}

func NewAutoRedirect(options AutoRedirectOptions) (AutoRedirect, error) {
	r := &autoRedirect{
		tunOptions:               options.TunOptions,
		ctx:                      options.Context,
		handler:                  options.Handler,
		logger:                   options.Logger,
		networkMonitor:           options.NetworkMonitor,
		interfaceFinder:          options.InterfaceFinder,
		tableName:                options.TableName,
		useNFTables:              runtime.GOOS != "android" && !options.DisableNFTables,
		androidVPNService:        options.AndroidVPNService,
		customRedirectPortFunc:   options.CustomRedirectPort,
		customRedirectListenerFD: options.CustomRedirectListenerFD,
		routeAddressSet:          options.RouteAddressSet,
	}
	if options.TunOptions.NetNs != "" {
		r.interfaceFinder = &networkNamespaceInterfaceFinder{control.NewDefaultInterfaceFinder(), options.TunOptions}
	}
	for _, mark := range []struct {
		field               *uint32
		defaultValue        uint32
		androidDefaultValue uint32
	}{
		{&r.tunOptions.AutoRedirectInputMark, DefaultAutoRedirectInputMark, DefaultAutoRedirectInputMarkAndroid},
		{&r.tunOptions.AutoRedirectOutputMark, DefaultAutoRedirectOutputMark, DefaultAutoRedirectOutputMarkAndroid},
		{&r.tunOptions.AutoRedirectResetMark, DefaultAutoRedirectResetMark, DefaultAutoRedirectResetMarkAndroid},
	} {
		value := effectiveMark(*mark.field, mark.defaultValue, mark.androidDefaultValue)
		if *mark.field != 0 && *mark.field != value {
			r.logger.Warn("configured mark ", iptablesHex(*mark.field), " overlaps the fwmark bits reserved by Android and is replaced by ", iptablesHex(value))
		}
		*mark.field = value
	}
	inputMark := r.tunOptions.AutoRedirectInputMark
	outputMark := r.tunOptions.AutoRedirectOutputMark
	resetMark := r.tunOptions.AutoRedirectResetMark
	if inputMark == outputMark || inputMark == resetMark || outputMark == resetMark {
		return nil, E.New("auto_redirect marks must be distinct")
	}
	r.configureMarks(false)
	err := r.initializeBackend()
	if err != nil {
		return nil, err
	}
	r.tunOptions.autoRedirectIPTablesDNS = !r.useNFTables
	return r, nil
}

type routeAddresses struct {
	include4        []netip.Prefix
	include6        []netip.Prefix
	exclude4        []netip.Prefix
	exclude6        []netip.Prefix
	dynamicInclude4 bool
	dynamicInclude6 bool
}

func (r *autoRedirect) hasRouteAddressConfig() bool {
	return len(r.tunOptions.Inet4RouteAddress) > 0 || len(r.tunOptions.Inet6RouteAddress) > 0 || r.routeAddressSet != nil
}

func (r *autoRedirect) hasRouteExcludeAddressConfig() bool {
	return len(r.tunOptions.Inet4RouteExcludeAddress) > 0 || len(r.tunOptions.Inet6RouteExcludeAddress) > 0 || r.routeAddressSet != nil
}

func (r *autoRedirect) hasAddressFilter() bool {
	return r.hasRouteAddressConfig() || r.hasRouteExcludeAddressConfig()
}

func (r *autoRedirect) loadRouteAddressSets() (routeAddresses, error) {
	addresses := routeAddresses{
		include4: slices.Clone(r.tunOptions.Inet4RouteAddress),
		include6: slices.Clone(r.tunOptions.Inet6RouteAddress),
		exclude4: slices.Clone(r.tunOptions.Inet4RouteExcludeAddress),
		exclude6: slices.Clone(r.tunOptions.Inet6RouteExcludeAddress),
	}
	if r.routeAddressSet != nil {
		dynamicInclude, dynamicExclude, err := r.routeAddressSet()
		if err != nil {
			return routeAddresses{}, E.Cause(err, "fetch route address set")
		}
		for _, prefix := range dynamicInclude {
			if prefix.Addr().Is4() {
				addresses.include4 = append(addresses.include4, prefix)
				addresses.dynamicInclude4 = true
			} else if prefix.Addr().Is6() {
				addresses.include6 = append(addresses.include6, prefix)
				addresses.dynamicInclude6 = true
			}
		}
		for _, prefix := range dynamicExclude {
			if prefix.Addr().Is4() {
				addresses.exclude4 = append(addresses.exclude4, prefix)
			} else if prefix.Addr().Is6() {
				addresses.exclude6 = append(addresses.exclude6, prefix)
			}
		}
	}
	return addresses, nil
}

func (r *autoRedirect) Start() error {
	return r.startWithNFQueue(r.startNFQueue)
}

// Keep the real startup order in the pre-firewall failure regression.
func (r *autoRedirect) startWithNFQueue(startNFQueue func(routeAddresses) error) error {
	if !r.useNFTables && r.tunOptions.ExcludeMPTCP {
		return E.New("exclude_mptcp requires nftables")
	}
	addresses, err := r.loadRouteAddressSets()
	if err != nil {
		return err
	}
	err = r.startRedirectServer()
	if err != nil {
		return err
	}
	r.configureMarks(r.tproxyEnabled())
	err = startNFQueue(addresses)
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "start nfqueue")
	}
	if r.useNFTables {
		if r.tunOptions.NetNs != "" {
			var monitor NetworkUpdateMonitor
			monitor, err = NewNetworkUpdateMonitor(r.logger)
			if err != nil {
				_ = r.Close()
				return E.Cause(err, "create netns network monitor")
			}
			err = runInNetworkNamespace(r.tunOptions.NetNs, monitor.Start)
			if err != nil {
				_ = monitor.Close()
				_ = r.Close()
				return E.Cause(err, "start netns network monitor")
			}
			r.networkMonitor = monitor
			r.ownedNetworkMonitor = true
		}
		err = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			setupErr := r.setupNFTables(addresses)
			if setupErr != nil {
				return E.Cause(setupErr, "setup nftables")
			}
			if r.tunOptions.AutoRedirectMarkMode {
				r.redirectRoutesSetupAttempted.Store(true)
				setupErr = r.setupRedirectRoutes(addresses)
				if setupErr != nil {
					return E.Cause(setupErr, "setup redirect routes")
				}
			}
			r.enableForwarding()
			return nil
		})
		if err != nil {
			_ = r.Close()
			return err
		}
		return nil
	}
	err = r.reclaimStaleIPTables()
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "reclaim stale iptables")
	}
	r.firewallSetupAttempted.Store(true)
	r.redirectRoutesSetupAttempted.Store(true)
	err = r.setupRedirectRoutes(addresses)
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "setup redirect routes")
	}
	if r.androidVPNService {
		r.vpnServiceSetupAttempted.Store(true)
		err = r.setupAndroidVPNServiceRules()
		if err != nil {
			_ = r.Close()
			return E.Cause(err, "setup android vpn service rules")
		}
		r.bypassRouteSetupAttempted.Store(true)
		r.setupBypassRoute(addresses)
	}
	err = r.setupIPTables()
	if err != nil {
		_ = r.Close()
		return E.Cause(err, "setup iptables")
	}
	r.enableForwarding()
	r.registerNetworkCallback(func() {
		updateErr := r.updateIPTablesNetwork()
		if updateErr != nil {
			r.logger.Error(updateErr)
		}
	})
	return nil
}

func (r *autoRedirect) UpdateRouteAddressSet() error {
	if !r.hasAddressFilter() {
		return nil
	}
	addresses, err := r.loadRouteAddressSets()
	if err != nil {
		return err
	}
	if r.useNFTables {
		return runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			nftErr := r.nftablesUpdateRouteAddressSet(addresses)
			var routeErr error
			if r.tunOptions.AutoRedirectMarkMode {
				routeErr = r.reconcileTunFallbackRoutes(addresses)
			}
			return E.Errors(nftErr, routeErr)
		})
	}
	r.closeAccess.Lock()
	nfqueue := r.nfqueueHandler
	r.closeAccess.Unlock()
	if nfqueue != nil {
		filter, filterErr := buildNFQueueAddressFilter(addresses)
		if filterErr != nil {
			return filterErr
		}
		nfqueue.addressFilter.Store(filter)
	}
	routeErr := r.reconcileTunFallbackRoutes(addresses)
	var bypassErr error
	if r.androidVPNService {
		bypassErr = r.updateBypassRouteAddresses(addresses)
	}
	return E.Errors(routeErr, bypassErr)
}

// ReplaceRules rebuilds the firewall rules for the current tun options and
// keeps the redirect server and its routes, with their flows. It reports
// whether the rules follow the current options: false on the iptables
// backend, changing nothing, and when the new rules fail: a failed address
// load or a rejected transaction leaves the previous rules, while a table
// that fails to assemble stops the nftables owner, whose closed socket takes
// the previous table with it; true with the error of the fallback routes,
// which follow the rules.
func (r *autoRedirect) ReplaceRules() (bool, error) {
	if !r.useNFTables {
		return false, nil
	}
	addresses, err := r.loadRouteAddressSets()
	if err != nil {
		return false, err
	}
	var replaced bool
	err = runInNetworkNamespace(r.tunOptions.NetNs, func() error {
		if err := r.nftablesReplaceTable(addresses); err != nil {
			return err
		}
		replaced = true
		if r.tunOptions.AutoRedirectMarkMode {
			return r.reconcileTunFallbackRoutes(addresses)
		}
		return nil
	})
	return replaced, err
}

// RulesOwnerClosed reports whether the nftables table owner can no longer be reused.
func (r *autoRedirect) RulesOwnerClosed() bool {
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	return r.useNFTables && r.nftClosed
}

func (r *autoRedirect) neighborReclassification(previous *Options) (policyChanged, needed bool) {
	sameMAC := func(a, b net.HardwareAddr) bool { return bytes.Equal(a, b) }
	current := r.tunOptions
	if previous == nil || !slices.Equal(previous.IncludeInterface, current.IncludeInterface) ||
		!slices.Equal(previous.ExcludeInterface, current.ExcludeInterface) ||
		!slices.EqualFunc(previous.IncludeMACAddress, current.IncludeMACAddress, sameMAC) ||
		!slices.EqualFunc(previous.ExcludeMACAddress, current.ExcludeMACAddress, sameMAC) {
		return true, true
	}
	// A recorded IP may now belong to another MAC or link even when the
	// policy is unchanged. Such records still need a neighbor read.
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	return false, len(r.joinedAddresses) != 0 || len(r.leftAddresses) != 0
}

// ResetReclassified resets the forwarded flows of the LAN clients that the
// current options redirect differently from previous, nil when nothing was
// redirected: an established flow keeps the verdict of its first packet. It
// closes their redirected connections and deletes the conntrack entries from
// or to them, so their next packets meet the current rules as new flows; the
// reclassified sets reset the flows that a server or the tun device resumes.
// The sets follow the latest classification of each neighbor while the
// current options bear it out. Report the cleanup error separately from
// whether any session was targeted. The current rules are already in place.
func (r *autoRedirect) ResetReclassified(previous *Options, stack Stack) (bool, error) {
	policyChanged, needed := r.neighborReclassification(previous)
	if !needed {
		return false, nil
	}
	reset := false
	err := runInNetworkNamespace(r.tunOptions.NetNs, func() error {
		links, err := netlink.LinkList()
		if err != nil {
			return E.Cause(err, "list links")
		}
		var neighbors []netlink.Neigh
		linkNames := make(map[int]string)
		for _, link := range links {
			// Only Ethernet devices carry the source MAC the rules match: the
			// tun and loopback devices are left out.
			if link.Attrs().EncapType != "ether" {
				continue
			}
			linkNames[link.Attrs().Index] = link.Attrs().Name
			linkNeighbors, err := netlink.NeighList(link.Attrs().Index, netlink.FAMILY_ALL)
			if err != nil {
				return E.Cause(err, "list neighbors")
			}
			neighbors = append(neighbors, linkNeighbors...)
		}
		var joined, left []netlink.Neigh
		var queue *nfqueueHandler
		if policyChanged {
			joined, left = reclassifiedNeighbors(neighbors, linkNames, previous, r.tunOptions)
			// A live userspace mapping can outlast its conntrack entry and can
			// belong to a LAN source whose reply has never needed a neighbor lookup.
			r.closeAccess.Lock()
			queue = r.nfqueueHandler
			r.closeAccess.Unlock()
		}
		owner, tracksUDP := stack.(interface{ resetUDPClients(udpClients) int })
		hasSources := tracksUDP && previous != nil && queue != nil && queue.udpSources != nil && queue.udpSources.Len() != 0
		changedNeighbors := len(joined)+len(left) != 0
		var addresses []netlink.Addr
		if changedNeighbors || hasSources {
			addresses, err = netlink.AddrList(nil, netlink.FAMILY_ALL)
			if err != nil {
				err = E.Cause(err, "list local addresses")
			}
		}
		var clients, departingUDP udpClients
		var joiningUDP map[netip.Addr]queuedUDPSource
		if tracksUDP {
			clients = make(udpClients, len(left))
			for _, neighbor := range left {
				addr, _ := netip.AddrFromSlice(neighbor.IP)
				clients[addr.Unmap()] = true
			}
			if hasSources && err == nil {
				departingUDP, joiningUDP = queue.reclassifiedUDPSources(neighbors, linkNames, addresses, previous, r.tunOptions)
				maps.Copy(clients, departingUDP)
			}
			// Keep mappings usable while conntrack still sends packets to
			// the TUN. Also retire them on a failed conntrack read.
			defer func() {
				if len(clients) != 0 {
					reset = owner.resetUDPClients(clients) != 0 || reset
				}
			}()
		}
		if !changedNeighbors && len(departingUDP)+len(joiningUDP) == 0 {
			if r.useNFTables {
				if setErr := r.nftablesReclassify(neighbors, linkNames, nil, nil, nil, nil); setErr != nil {
					return E.Errors(err, E.Cause(setErr, "write reclassified neighbors"))
				}
			}
			return err
		}
		if err != nil {
			return err
		}
		var local []net.IP
		for _, address := range addresses {
			local = append(local, address.IP)
		}
		var flows []*netlink.ConntrackFlow
		if changedNeighbors || len(joiningUDP) != 0 {
			for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
				familyFlows, err := netlink.ConntrackTableList(netlink.ConntrackTable, family)
				if err != nil {
					return E.Cause(err, "list conntrack entries")
				}
				flows = append(flows, familyFlows...)
			}
			if changedNeighbors {
				joined, left = reclassifiedClients(joined, left, flows, local, r.tunOptions)
			}
		}
		filter := reclassifiedFlows{
			local: local, departingUDP: departingUDP, mask: r.ctMarkMask,
			inputMark: r.tunOptions.AutoRedirectInputMark, outputMark: r.tunOptions.AutoRedirectOutputMark,
		}
		if r.useNFTables {
			returning := filter.joiningUDPReplies(flows, joiningUDP, linkNames)
			if setErr := r.nftablesReclassify(neighbors, linkNames, joined, left, flows, returning); setErr != nil {
				// Keep these entries if their late replies could not be isolated.
				filter.joinedUDP = nil
				err = E.Cause(setErr, "write reclassified neighbors")
			}
		}
		// Only the installed left set rejects late TUN replies once a
		// bypass flow reuses the tuple. Retire uncovered mappings first.
		if len(clients) != 0 {
			uncovered := clients
			clients = nil
			if r.useNFTables && r.tunOptions.AutoRedirectMarkMode && err == nil && len(left) != 0 {
				clients = make(udpClients, len(left))
				for _, neighbor := range left {
					addr, _ := netip.AddrFromSlice(neighbor.IP)
					addr = addr.Unmap()
					if addr.Is4() && !r.enableIPv4 || addr.Is6() && !r.enableIPv6 {
						continue
					}
					clients[addr] = true
					delete(uncovered, addr)
				}
			}
			if len(uncovered) != 0 {
				reset = owner.resetUDPClients(uncovered) != 0
			}
		}
		changed := common.Map(slices.Concat(joined, left), func(it netlink.Neigh) net.IP { return it.IP })
		if len(changed) != 0 {
			r.logger.Info("reset flows of reclassified neighbors: ", fmt.Sprint(changed))
			reset = r.redirectServer.closeConnectionsFrom(changed) != 0 || reset
		} else if len(departingUDP)+len(filter.joinedUDP) == 0 {
			return err
		}
		filter.joined, filter.left = changed[:len(joined)], changed[len(joined):]
		filter.markMode = r.useNFTables && r.tunOptions.AutoRedirectMarkMode
		for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
			matched, deleteErr := netlink.ConntrackDeleteFilter(netlink.ConntrackTable, family, filter)
			reset = reset || matched != 0
			if deleteErr != nil {
				err = E.Errors(err, E.Cause(deleteErr, "delete conntrack entries"))
			}
		}
		return err
	})
	if err != nil {
		r.logger.Warn("reset flows of reclassified neighbors: ", err)
	}
	return reset, err
}

// Only supplement missing neighbors for UDP. A client may switch back to
// the tunnel before its first direct reply triggers neighbor discovery.
func (h *nfqueueHandler) reclassifiedUDPSources(neighbors []netlink.Neigh, linkNames map[int]string, addresses []netlink.Addr, previous, next *Options) (leaving udpClients, joining map[netip.Addr]queuedUDPSource) {
	leaving = make(udpClients)
	joining = make(map[netip.Addr]queuedUDPSource)
	known := make(map[netip.Addr]bool, len(neighbors)+len(addresses))
	for _, neighbor := range neighbors {
		if len(neighbor.HardwareAddr) != 0 {
			addr, _ := netip.AddrFromSlice(neighbor.IP)
			known[addr.Unmap()] = true
		}
	}
	for _, address := range addresses {
		addr, _ := netip.AddrFromSlice(address.IP)
		known[addr.Unmap()] = true
	}
	for _, addr := range h.udpSources.Keys() {
		if known[addr] {
			continue
		}
		source, found := h.udpSources.Peek(addr)
		link := linkNames[source.linkIndex]
		redirected := redirects(next, link, source.mac[:])
		if !found || link == "" || redirects(previous, link, source.mac[:]) == redirected {
			continue
		}
		// An upstream router's MAC can also appear on queued packets. Their
		// remote source addresses do not belong to the receiving link.
		if slices.ContainsFunc(addresses, func(it netlink.Addr) bool {
			return it.LinkIndex == source.linkIndex && it.Contains(addr.AsSlice())
		}) {
			if redirected {
				joining[addr] = source
			} else {
				leaving[addr] = true
			}
		}
	}
	return
}

// reclassifiedNeighbors returns the neighbors whose packets, received on
// their link in linkNames, next newly redirects compared to previous, and
// those next no longer redirects. Incomplete neighbors have no MAC.
func reclassifiedNeighbors(neighbors []netlink.Neigh, linkNames map[int]string, previous, next *Options) (joined, left []netlink.Neigh) {
	for _, neighbor := range neighbors {
		if len(neighbor.HardwareAddr) == 0 {
			continue
		}
		link := linkNames[neighbor.LinkIndex]
		redirected := redirects(next, link, neighbor.HardwareAddr)
		if redirects(previous, link, neighbor.HardwareAddr) != redirected {
			if redirected {
				joined = append(joined, neighbor)
			} else {
				left = append(left, neighbor)
			}
		}
	}
	return
}

// reclassifiedNeighbor is a recorded reclassified neighbor: the link and MAC
// its classification follows and, joined, the joined flow set keys of its UDP
// flows.
type reclassifiedNeighbor struct {
	link     string
	mac      net.HardwareAddr
	flowKeys [][]byte
	udpOnly  bool
}

// joinedFlowKeys returns the joined flow set keys of the UDP flows from or to
// the joined device: the packets a server sends to the device on each,
// server address . server port . device address . device port, every field
// padded to 4 bytes.
func joinedFlowKeys(flows []*netlink.ConntrackFlow, device net.IP) (keys [][]byte) {
	for _, flow := range flows {
		tuple := flow.Forward
		if tuple.Protocol != unix.IPPROTO_UDP {
			continue
		}
		if device.Equal(tuple.SrcIP) {
			keys = append(keys, joinedFlowKey(tuple.DstIP, tuple.DstPort, tuple.SrcIP, tuple.SrcPort))
		} else if device.Equal(tuple.DstIP) {
			keys = append(keys, joinedFlowKey(tuple.SrcIP, tuple.SrcPort, tuple.DstIP, tuple.DstPort))
		}
	}
	return
}

func joinedFlowKey(server net.IP, serverPort uint16, device net.IP, devicePort uint16) []byte {
	address := func(it net.IP) []byte {
		if it4 := it.To4(); it4 != nil {
			return it4
		}
		return it.To16()
	}
	key := binary.BigEndian.AppendUint16(address(server), serverPort)
	key = append(append(key, 0, 0), address(device)...)
	return append(binary.BigEndian.AppendUint16(key, devicePort), 0, 0)
}

// forwardedSources returns, in their 16-byte form, the sources of the flows
// the host forwards, those neither from nor to a local address: the LAN
// clients. The servers, routers and multicast groups among the neighbors
// only answer them, and in exclude mode they would count as reclassified:
// resetting the flows to them, or dropping those joining them, would cut
// the flows of the clients the rules still redirect alike.
func forwardedSources(flows []*netlink.ConntrackFlow, local []net.IP) map[string]bool {
	sources := make(map[string]bool)
	for _, flow := range flows {
		if !slices.ContainsFunc(local, flow.Forward.SrcIP.Equal) && !slices.ContainsFunc(local, flow.Forward.DstIP.Equal) {
			sources[string(flow.Forward.SrcIP.To16())] = true
		}
	}
	return sources
}

// reclassifiedClients returns the LAN clients among the joined and left
// neighbors: the forwarded sources and, joined, the neighbors the options
// include by MAC, named clients whether or not conntrack holds a flow from
// them.
func reclassifiedClients(joined, left []netlink.Neigh, flows []*netlink.ConntrackFlow, local []net.IP, options *Options) ([]netlink.Neigh, []netlink.Neigh) {
	sources := forwardedSources(flows, local)
	notClient := func(neighbor netlink.Neigh) bool { return !sources[string(neighbor.IP.To16())] }
	notNamedClient := func(neighbor netlink.Neigh) bool {
		return notClient(neighbor) && !slices.ContainsFunc(options.IncludeMACAddress, func(it net.HardwareAddr) bool { return bytes.Equal(it, neighbor.HardwareAddr) })
	}
	return slices.DeleteFunc(joined, notNamedClient), slices.DeleteFunc(left, notClient)
}

// redirects mirrors the interface and MAC rules for a packet from mac received
// on link; nil options redirect nothing.
func redirects(options *Options, link string, mac net.HardwareAddr) bool {
	matches := func(it net.HardwareAddr) bool { return bytes.Equal(it, mac) }
	return options != nil && (len(options.IncludeInterface) == 0 || slices.Contains(options.IncludeInterface, link)) &&
		!slices.Contains(options.ExcludeInterface, link) &&
		(len(options.IncludeMACAddress) == 0 || slices.ContainsFunc(options.IncludeMACAddress, matches)) &&
		!slices.ContainsFunc(options.ExcludeMACAddress, matches)
}

// reclassifiedFlows matches the flows from or to its neighbors: a server that
// keeps sending resumes a deleted flow as one originated from the server. The
// flows originated from a local address are the host's own and keep their
// route.
type reclassifiedFlows struct {
	joined, left, local         []net.IP
	markMode                    bool
	departingUDP                udpClients
	joinedUDP                   map[string]bool
	mask, inputMark, outputMark uint32
}

// Install the exact reverse tuples before deleting their bypass marks.
// The subsequent conntrack dump may also contain newer flows.
func (f *reclassifiedFlows) joiningUDPReplies(flows []*netlink.ConntrackFlow, joining map[netip.Addr]queuedUDPSource, links map[int]string) map[string]reclassifiedNeighbor {
	if len(joining) == 0 {
		return nil
	}
	records := make(map[string]reclassifiedNeighbor)
	f.joinedUDP = make(map[string]bool)
	for _, flow := range flows {
		t := flow.Forward
		if t.Protocol != unix.IPPROTO_UDP || flow.Mark&f.mask != f.outputMark {
			continue
		}
		addr, _ := netip.AddrFromSlice(t.SrcIP)
		source, ok := joining[addr.Unmap()]
		if !ok || slices.ContainsFunc(f.local, t.DstIP.Equal) {
			continue
		}
		key := joinedFlowKey(t.DstIP, t.DstPort, t.SrcIP, t.SrcPort)
		id := string(t.SrcIP.To16())
		record := records[id]
		record.link, record.mac, record.udpOnly = links[source.linkIndex], source.mac[:], true
		record.flowKeys = append(record.flowKeys, key)
		records[id] = record
		f.joinedUDP[string(key)] = true
	}
	return records
}

func (f reclassifiedFlows) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	tuple := flow.Forward
	if slices.ContainsFunc(f.local, tuple.SrcIP.Equal) {
		return false
	}
	// The rules are already live. Keep client UDP entries whose mark
	// shows they took the new path before the deletion dump.
	if slices.ContainsFunc(f.joined, tuple.SrcIP.Equal) {
		return tuple.Protocol != unix.IPPROTO_UDP || !f.markMode || flow.Mark&f.mask != f.inputMark
	}
	if slices.ContainsFunc(f.left, tuple.SrcIP.Equal) {
		return tuple.Protocol != unix.IPPROTO_UDP || !f.markMode || flow.Mark&f.mask != f.outputMark
	}
	if slices.ContainsFunc(f.joined, tuple.DstIP.Equal) || slices.ContainsFunc(f.left, tuple.DstIP.Equal) {
		return true
	}
	if tuple.Protocol != unix.IPPROTO_UDP {
		return false
	}
	if len(f.joinedUDP) != 0 && flow.Mark&f.mask == f.outputMark {
		return f.joinedUDP[string(joinedFlowKey(tuple.DstIP, tuple.DstPort, tuple.SrcIP, tuple.SrcPort))]
	}
	if len(f.departingUDP) == 0 || flow.Mark&f.mask != f.inputMark {
		return false
	}
	src, _ := netip.AddrFromSlice(tuple.SrcIP)
	return f.departingUDP[src.Unmap()] && !slices.ContainsFunc(f.local, tuple.DstIP.Equal)
}

func (r *autoRedirect) registerNetworkCallback(callback NetworkUpdateCallback) {
	if r.networkMonitor != nil {
		r.networkListener = r.networkMonitor.RegisterCallback(callback)
		return
	}
	if r.tunOptions.InterfaceMonitor != nil {
		r.interfaceListener = r.tunOptions.InterfaceMonitor.RegisterCallback(func(defaultInterface *control.Interface, flags int) {
			callback()
		})
		return
	}
	r.logger.Warn("no network monitor available, address and route updates are disabled")
}

func (r *autoRedirect) unregisterNetworkCallback() {
	if r.networkListener != nil {
		r.networkMonitor.UnregisterCallback(r.networkListener)
		r.networkListener = nil
	}
	if r.interfaceListener != nil {
		r.tunOptions.InterfaceMonitor.UnregisterCallback(r.interfaceListener)
		r.interfaceListener = nil
	}
}

func (r *autoRedirect) initializeBackend() error {
	var err error
	// iptables-nft refuses DROP in the nat table, where the MPTCP fallback drop belongs.
	if r.tunOptions.ExcludeMPTCP && !r.useNFTables {
		return E.New("exclude_mptcp requires nftables")
	}
	if runtime.GOOS == "android" {
		if os.Getuid() != 0 {
			return E.New("auto_redirect requires root")
		}
		if len(r.tunOptions.Inet4Address) > 0 {
			r.iptablesPath, err = findIPTablesBinary(false)
			if err != nil {
				return E.Cause(err, "iptables is required")
			}
			r.enableIPv4 = true
		}
		if len(r.tunOptions.Inet6Address) > 0 {
			r.ip6tablesPath, err = findIPTablesBinary(true)
			if err != nil {
				return E.Cause(err, "ip6tables is required")
			}
			r.enableIPv6 = true
		}
		return nil
	}
	if r.tunOptions.NetNs != "" && !r.useNFTables {
		return E.New("auto_redirect in network namespace requires nftables")
	}
	if r.useNFTables {
		err = runInNetworkNamespace(r.tunOptions.NetNs, r.initializeNFTables)
		if err != nil {
			_, lookErr := exec.LookPath("iptables")
			if r.tunOptions.NetNs != "" || r.tunOptions.ExcludeMPTCP || lookErr != nil {
				return E.Cause(err, "missing nftables support")
			}
			r.logger.Warn("nftables not available, fallback to iptables: ", err)
			r.useNFTables = false
		}
	}
	if len(r.tunOptions.Inet4Address) > 0 {
		r.enableIPv4 = true
		if !r.useNFTables {
			r.iptablesPath, err = exec.LookPath("iptables")
			if err != nil {
				return E.Cause(err, "iptables is required")
			}
			err = exec.Command(r.iptablesPath, "-w", "-t", iptablesTableNAT, "-S").Run()
			if err != nil {
				return E.Cause(err, "iptables nat table is required")
			}
		}
	}
	if len(r.tunOptions.Inet6Address) > 0 {
		r.enableIPv6 = true
		if !r.useNFTables {
			r.ip6tablesPath, err = exec.LookPath("ip6tables")
			if err != nil {
				return E.Cause(err, "ip6tables is required")
			}
		}
	}
	return nil
}

func (r *autoRedirect) tproxyEnabled() bool {
	return !r.useNFTables && r.enableIPv6 && (!r.androidVPNService || r.customRedirectTransparent)
}

func (r *autoRedirect) prepareCustomTransparentListener() error {
	fd, err := r.customRedirectListenerFD()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	err = syscall.SetsockoptInt(fd, syscall.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
	if err != nil {
		return E.Cause(err, "set IPV6_TRANSPARENT")
	}
	err = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(r.tunOptions.AutoRedirectOutputMark|androidSecureVPNMask))
	if err != nil {
		return E.Cause(err, "set SO_MARK")
	}
	return nil
}

func (r *autoRedirect) startRedirectServer() error {
	if r.customRedirectPortFunc != nil {
		r.customRedirectPort = r.customRedirectPortFunc()
	}
	if r.customRedirectPort > 0 {
		if !r.useNFTables && r.enableIPv6 && r.androidVPNService && r.customRedirectListenerFD != nil {
			err := r.prepareCustomTransparentListener()
			if err != nil {
				r.logger.Warn("IPv6 TCP falls back to the tun stack: prepare transparent listener: ", err)
			} else {
				r.customRedirectTransparent = true
			}
		}
		return nil
	}
	var listenAddress netip.Addr
	if r.enableIPv6 {
		listenAddress = netip.IPv6Unspecified()
	} else {
		listenAddress = netip.IPv4Unspecified()
	}
	server := NewRedirectServer(r.ctx, r.handler, r.logger, listenAddress, r.tunOptions, r.interfaceFinder)
	server.useNFTables = r.useNFTables
	if r.tproxyEnabled() {
		server.transparent = true
		server.listenMark = r.tunOptions.AutoRedirectOutputMark
	}
	if r.useNFTables && r.enableIPv6 && r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
		server.packetHandler = r.handler
	}
	err := runInNetworkNamespace(r.tunOptions.NetNs, server.Start)
	if err != nil {
		return E.Cause(err, "start redirect server")
	}
	r.redirectServer = server
	return nil
}

const tcpOptionMultipathTCP = 30

func (r *autoRedirect) startNFQueue(addresses routeAddresses) error {
	handler := &nfqueueHandler{
		handler:         r.handler,
		tunOptions:      r.tunOptions,
		interfaceFinder: r.interfaceFinder,
		logger:          r.logger,
		queue:           r.effectiveNFQueue(),
		inputMark:       r.tunOptions.AutoRedirectInputMark,
		outputMark:      r.tunOptions.AutoRedirectOutputMark,
		resetMark:       r.tunOptions.AutoRedirectResetMark,
		tproxyMark:      r.tproxyMark,
		markMask:        r.packetMarkMask,
		// A queue verdict leaves the whole iptables mangle hook, while nftables base chains
		// continue on NF_ACCEPT.
		repeatOnAccept: !r.useNFTables,
	}
	if r.useNFTables && r.tunOptions.AutoRedirectMarkMode {
		handler.udpSources = common.Must1(freelru.New[netip.Addr, queuedUDPSource](4096, maphash.NewHasher[netip.Addr]().Hash32, false))
		handler.udpSources.SetLifetime(defaultUDPTimeout)
	}
	if !r.useNFTables {
		if r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
			if r.enableIPv4 {
				dns4, err := r.tunOptions.Inet4DNSAddress()
				if err != nil {
					return err
				}
				if len(dns4) > 0 {
					handler.dnsServer4 = dns4[0]
				}
			}
			if r.enableIPv6 {
				dns6, err := r.tunOptions.Inet6DNSAddress()
				if err != nil {
					return err
				}
				if len(dns6) > 0 {
					handler.dnsServer6 = dns6[0]
				}
			}
		}
		if r.hasAddressFilter() {
			filter, err := buildNFQueueAddressFilter(addresses)
			if err != nil {
				return err
			}
			handler.addressFilter.Store(filter)
		}
	}
	err := runInNetworkNamespace(r.tunOptions.NetNs, handler.Start)
	if err != nil {
		return err
	}
	r.nfqueueHandler = handler
	return nil
}

func (r *autoRedirect) updateIPTablesNetwork() error {
	r.iptablesAccess.Lock()
	defer r.iptablesAccess.Unlock()
	if r.iptablesClosed {
		return nil
	}
	err := r.updateIPTablesLocalAddresses()
	if err != nil {
		err = E.Cause(err, "update local address chains")
	}
	routeErr := r.updateRedirectRoutes()
	if routeErr != nil {
		routeErr = E.Cause(routeErr, "update redirect routes")
	}
	var vpnServiceErr error
	var bypassErr error
	if r.androidVPNService {
		vpnServiceErr = r.updateAndroidVPNServiceRules()
		if vpnServiceErr != nil {
			vpnServiceErr = E.Cause(vpnServiceErr, "update android vpn service rules")
		}
		bypassErr = r.updateBypassRoute()
		if bypassErr != nil {
			bypassErr = E.Cause(bypassErr, "update bypass route")
		}
	}
	return E.Errors(err, routeErr, vpnServiceErr, bypassErr)
}

// OnRedirectReset reports whether closing this owner actually targets
// sessions, after separating out the local TCP flows kept by the NAT hold.
func (r *autoRedirect) OnRedirectReset(notify func()) {
	r.closeAccess.Lock()
	defer r.closeAccess.Unlock()
	if r.redirectServer != nil {
		r.redirectServer.onReset = notify
	}
}

// KeepLocalConnections makes the next Close leave accepted local flows open,
// if there are any, and run closed once after the last of them ends. Close
// also leaves the redirect routes through which flows from sockets bound to an
// interface reach the server; it returns their release, nil when it keeps no
// flow. A nil closed restores the reset of every flow.
func (r *autoRedirect) KeepLocalConnections(closed func()) func() error {
	kept := r.redirectServer != nil && r.redirectServer.keepLocalConnections(closed)
	r.redirectRouteAccess.Lock()
	defer r.redirectRouteAccess.Unlock()
	r.keepRedirectRoutes = kept
	if !kept {
		heldRedirectTables.Delete(r.redirectRouteTableIndex)
		return nil
	}
	heldRedirectTables.Store(r.redirectRouteTableIndex, struct{}{})
	return func() error {
		return runInNetworkNamespace(r.tunOptions.NetNs, func() error {
			r.redirectRouteAccess.Lock()
			defer r.redirectRouteAccess.Unlock()
			heldRedirectTables.Delete(r.redirectRouteTableIndex)
			return r.clearOwnedRedirectRoutes(netlink.RouteDel, netlink.RuleDel)
		})
	}
}

func (r *autoRedirect) Close() (closeErr error) {
	r.closeAccess.Lock()
	defer r.closeAccess.Unlock()
	if r.useNFTables {
		// Serialize against setup and in-flight callbacks before reading attempt
		// flags. Unregister only after releasing this lock: a monitor may wait
		// for an already dispatched callback to finish.
		r.nftAccess.Lock()
		r.nftClosed = true
		r.nftAccess.Unlock()
		r.unregisterNetworkCallback()
		r.stopDockerFirewallMonitor()
		defer func() {
			// A vanished target namespace must not keep the owning socket alive.
			// Closing its fd does not require entering that namespace again.
			r.nftAccess.Lock()
			defer r.nftAccess.Unlock()
			if r.nftConn != nil {
				closeErr = E.Errors(closeErr, r.nftConn.CloseLasting())
				r.nftConn = nil
			}
		}()
	}
	// Attempt latches stay set so post-attempt cleanup retains its legacy retry
	// behavior. Before any firewall/route setup, Close must not sweep another
	// instance's resources just because they share a table or chain name.
	firewallAttempted := r.firewallSetupAttempted.Load()
	routesAttempted := r.redirectRoutesSetupAttempted.Load()
	vpnServiceAttempted := r.vpnServiceSetupAttempted.Load()
	bypassAttempted := r.bypassRouteSetupAttempted.Load()
	if r.useNFTables {
		if firewallAttempted || routesAttempted {
			closeErr = E.Errors(closeErr, runInNetworkNamespace(r.tunOptions.NetNs, func() error {
				var cleanupErr error
				if firewallAttempted {
					cleanupErr = r.cleanupNFTables()
				}
				if routesAttempted {
					cleanupErr = E.Errors(cleanupErr, r.cleanupRedirectRoutes())
				}
				return cleanupErr
			}))
		}
		if r.ownedNetworkMonitor {
			_ = r.networkMonitor.Close()
			r.ownedNetworkMonitor = false
		}
	} else {
		r.unregisterNetworkCallback()
		if firewallAttempted {
			closeErr = E.Errors(closeErr, r.cleanupIPTables())
		}
		if routesAttempted {
			closeErr = E.Errors(closeErr, r.cleanupRedirectRoutes())
		}
		if r.androidVPNService {
			if bypassAttempted {
				closeErr = E.Errors(closeErr, r.cleanupBypassRoute())
			}
			if vpnServiceAttempted {
				closeErr = E.Errors(closeErr, r.cleanupAndroidVPNServiceRules())
			}
		}
	}
	if r.nfqueueHandler != nil {
		r.nfqueueHandler.Close()
		r.nfqueueHandler = nil
	}
	if r.redirectServer != nil {
		err := r.redirectServer.Close()
		r.redirectServer = nil
		closeErr = E.Errors(closeErr, err)
	}
	return closeErr
}

func (r *autoRedirect) initializeNFTables() error {
	nft, err := nftables.New()
	if err != nil {
		return err
	}
	defer nft.CloseLasting()
	_, err = nft.ListTablesOfFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return err
	}
	err = r.nftablesProbe(nftables.ChainTypeNAT)
	if err != nil {
		return E.Cause(err, "create inet nat chain (Linux 5.2 or later is required)")
	}
	err = r.nftablesProbe(nftables.ChainTypeFilter, &expr.Reject{Type: unix.NFT_REJECT_TCP_RST})
	if err != nil {
		r.logger.Debug("reject in prerouting is not supported (Linux 5.9 or later is required), reject in input and forward instead: ", err)
	} else {
		r.preroutingReject = true
	}
	err = r.nftablesProbe(nftables.ChainTypeFilter,
		&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
	)
	if err != nil {
		r.logger.Warn("fib expression not available, local addresses are excluded by address sets only (missing nft_fib_inet kernel module?): ", err)
	} else {
		r.fibAddrType = true
	}
	err = r.nftablesProbe(nftables.ChainTypeFilter, &expr.Queue{Num: r.effectiveNFQueue(), Flag: expr.QueueFlagBypass})
	if err != nil {
		return E.Cause(err, "create queue rule (missing nft_queue kernel module?)")
	}
	r.useNFTables = true
	return nil
}

func (r *autoRedirect) redirectPort() uint16 {
	if r.customRedirectPort > 0 {
		return uint16(r.customRedirectPort)
	}
	return r.redirectServer.Port()
}

// netd (server/RouteController.cpp) identifies a network's route table as
// ifindex + ROUTE_TABLE_OFFSET_FROM_INDEX, selects VPN traffic with the
// secure (fwmark 0x0/0x20000) and bypassable (fwmark 0x0/0x30000) uid range
// rules, the local network with a rule matching fwmark 0x0/0x10000, and the
// default network with a rule matching fwmark 0x0/0xffff without a uid range.
const (
	androidRouteTableOffsetFromIndex = 1000
	androidExplicitSelectMask        = 0x10000
	androidSecureVPNMask             = 0x20000
	androidBypassableVPNMask         = 0x30000
	androidNetIDMask                 = 0xFFFF
)

func autoRedirectOutputMarkMask(inputMark uint32, outputMark uint32, resetMark uint32) uint32 {
	mask := outputMark
	for _, other := range []uint32{inputMark, resetMark} {
		if other&mask == outputMark {
			diff := other ^ outputMark
			mask |= diff & -diff
		}
	}
	return mask
}

func (r *autoRedirect) configureMarks(enableTProxy bool) {
	inputMark := r.tunOptions.AutoRedirectInputMark
	outputMark := r.tunOptions.AutoRedirectOutputMark
	resetMark := r.tunOptions.AutoRedirectResetMark
	ctMarkMask := inputMark | outputMark
	tunFlowMark := ctMarkMask
	if tunFlowMark == inputMark {
		tunFlowMark = ctMarkMask &^ outputMark
	} else if tunFlowMark == outputMark {
		tunFlowMark = ctMarkMask &^ inputMark
	}
	var tproxyMark uint32
	if runtime.GOOS == "android" {
		androidMarkMask := inputMark | outputMark | resetMark
		if enableTProxy {
			freeBits := ^uint32(androidReservedMarkMask)
			for bit := uint32(1); bit != 0; bit <<= 1 {
				if freeBits&bit != 0 && androidMarkMask&bit == 0 {
					tproxyMark = bit
					break
				}
			}
			if tproxyMark == 0 {
				for candidate := freeBits; candidate != 0; candidate = (candidate - 1) & freeBits {
					if candidate != inputMark && candidate != outputMark && candidate != resetMark && candidate != tunFlowMark {
						tproxyMark = candidate
						break
					}
				}
			}
			androidMarkMask |= tproxyMark
			ctMarkMask |= tproxyMark
		}
		r.androidMarkMask = androidMarkMask
	} else {
		outputMarkMask := autoRedirectOutputMarkMask(inputMark, outputMark, resetMark)
		if enableTProxy {
			valid := func(candidate uint32) bool {
				return candidate != 0 &&
					candidate != inputMark &&
					candidate != outputMark &&
					candidate != resetMark &&
					candidate != tunFlowMark &&
					candidate&outputMarkMask != outputMark
			}
			for bit := uint32(1); bit != 0 && tproxyMark == 0; bit <<= 1 {
				if ctMarkMask&bit == 0 {
					continue
				}
				if valid(bit) {
					tproxyMark = bit
				} else if valid(ctMarkMask &^ bit) {
					tproxyMark = ctMarkMask &^ bit
				}
			}
			if tproxyMark == 0 {
				for bit := uint32(1); bit != 0; bit <<= 1 {
					if ctMarkMask&bit == 0 && valid(bit) {
						tproxyMark = bit
						ctMarkMask |= bit
						break
					}
				}
			}
		}
		r.outputMarkMask = outputMarkMask
	}
	r.ctMarkMask = ctMarkMask
	r.tunFlowMark = tunFlowMark
	r.tproxyMark = tproxyMark
}

func (r *autoRedirect) packetMarkMask(mark uint32) uint32 {
	if runtime.GOOS == "android" {
		return r.androidMarkMask
	}
	if mark == r.tunOptions.AutoRedirectOutputMark {
		return r.outputMarkMask
	}
	return math.MaxUint32
}

func (r *autoRedirect) effectiveNFQueue() uint16 {
	if r.tunOptions.AutoRedirectNFQueue != 0 {
		return r.tunOptions.AutoRedirectNFQueue
	}
	return DefaultAutoRedirectNFQueue
}

func (r *autoRedirect) shouldSkipOutputChain() bool {
	return len(r.tunOptions.IncludeInterface) > 0 && !common.Contains(r.tunOptions.IncludeInterface, "lo") || common.Contains(r.tunOptions.ExcludeInterface, "lo")
}

func (r *autoRedirect) enableForwarding() {
	// The managed gateway checks forwarding before applying MAC rules.
	// NativeTun.start already handles strict rp_filter on the TUN itself.
	if runtime.GOOS == "android" || r.tunOptions.PreserveHostForwarding {
		return
	}
	write := func(path string, value string, prepare func()) {
		content, err := os.ReadFile(path)
		if err != nil {
			r.logger.Debug(E.Cause(err, "read ", path))
			return
		}
		if strings.TrimSpace(string(content)) == value {
			return
		}
		if prepare != nil {
			prepare()
		}
		err = os.WriteFile(path, []byte(value), 0o644)
		if err != nil {
			r.logger.Warn(E.Cause(err, "write ", path))
		}
	}
	if r.enableIPv4 {
		write("/proc/sys/net/ipv4/ip_forward", "1", nil)
		entries, err := os.ReadDir("/proc/sys/net/ipv4/conf")
		if err != nil {
			r.logger.Debug(E.Cause(err, "read /proc/sys/net/ipv4/conf"))
		}
		for _, entry := range entries {
			write("/proc/sys/net/ipv4/conf/"+entry.Name()+"/rp_filter", "0", nil)
		}
	}
	if r.enableIPv6 {
		write("/proc/sys/net/ipv6/conf/all/forwarding", "1", r.overruleAcceptRA)
	}
}

// Writing conf/all/forwarding=1 purges RA-learned default routes on every
// interface whose accept_ra is not 2 (rt6_purge_dflt_routers) and copies
// forwarding=1 to conf/default and every existing interface
// (addrconf_fixup_forwarding), after which ipv6_accept_ra() requires
// accept_ra=2; raise interfaces left at the host default of 1 beforehand so
// SLAAC default routes survive.
func (r *autoRedirect) overruleAcceptRA() {
	entries, err := os.ReadDir("/proc/sys/net/ipv6/conf")
	if err != nil {
		r.logger.Debug(E.Cause(err, "read /proc/sys/net/ipv6/conf"))
		return
	}
	for _, entry := range entries {
		if entry.Name() == "all" {
			continue
		}
		path := "/proc/sys/net/ipv6/conf/" + entry.Name() + "/accept_ra"
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(content)) != "1" {
			continue
		}
		err = os.WriteFile(path, []byte("2"), 0o644)
		if err != nil {
			r.logger.Debug(E.Cause(err, "overrule ", path))
		}
	}
}

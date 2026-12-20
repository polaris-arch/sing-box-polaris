package tun

import (
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type networkUpdateMonitor struct {
	access          sync.Mutex
	callbacks       list.List[NetworkUpdateCallback]
	routeSocketFile *os.File
	closeOnce       sync.Once
	done            chan struct{}
	logger          logger.Logger
}

func NewNetworkUpdateMonitor(logger logger.Logger) (NetworkUpdateMonitor, error) {
	return &networkUpdateMonitor{
		logger: logger,
		done:   make(chan struct{}),
	}, nil
}

func (m *networkUpdateMonitor) Start() error {
	go m.loopUpdate()
	return nil
}

func (m *networkUpdateMonitor) loopUpdate() {
	for {
		select {
		case <-m.done:
			return
		default:
		}
		err := m.loopUpdate0()
		select {
		case <-m.done:
			return
		default:
		}
		m.logger.Error("listen network update: ", err)
		select {
		case <-m.done:
			return
		case <-time.After(time.Second):
		}
	}
}

func (m *networkUpdateMonitor) loopUpdate0() error {
	routeSocket, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return err
	}
	err = unix.SetNonblock(routeSocket, true)
	if err != nil {
		unix.Close(routeSocket)
		return err
	}
	routeSocketFile := os.NewFile(uintptr(routeSocket), "route")
	defer routeSocketFile.Close()
	m.access.Lock()
	select {
	case <-m.done:
		m.access.Unlock()
		return nil
	default:
	}
	m.routeSocketFile = routeSocketFile
	m.access.Unlock()

	// Refresh observations after any gap in listening.
	m.emit()
	buffer := buf.NewPacket()
	defer buffer.Release()
	for {
		n, err := routeSocketFile.Read(buffer.FreeBytes())
		if err != nil {
			return err
		}
		if isRouteUpdate(buffer.FreeBytes()[:n]) {
			m.emit()
		}
	}
}

func isRouteUpdate(data []byte) bool {
	messages, err := route.ParseRIB(route.RIBTypeRoute, data)
	if err != nil {
		return false
	}
	for _, message := range messages {
		switch message := message.(type) {
		case *route.RouteMessage:
			// Dials on a dead interface can broadcast RTM_MISS continuously.
			// Failed lookups do not change the route table.
			switch message.Type {
			case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
				return true
			}
		case *route.InterfaceMessage, *route.InterfaceAddrMessage:
			return true
		}
	}
	// xnu's rt_ifmsg leaves ifm_addrs empty on RTM_IFINFO, which x/net/route skips as nil.
	for len(data) >= 4 {
		length := int(binary.NativeEndian.Uint16(data[:2]))
		if length == 0 || len(data) < length {
			break
		}
		if data[2] == unix.RTM_VERSION && (data[3] == unix.RTM_IFINFO || data[3] == unix.RTM_IFINFO2) {
			return true
		}
		data = data[length:]
	}
	return false
}

func (m *networkUpdateMonitor) Close() error {
	m.closeOnce.Do(func() {
		m.access.Lock()
		close(m.done)
		routeSocketFile := m.routeSocketFile
		m.access.Unlock()
		if routeSocketFile != nil {
			routeSocketFile.Close()
		}
	})
	return nil
}

func (m *defaultInterfaceMonitor) checkUpdate() error {
	var (
		defaultInterface *control.Interface
		err              error
	)
	if m.underNetworkExtension {
		defaultInterface, err = m.getDefaultInterfaceBySocket()
		if err != nil {
			return err
		}
	} else {
		ribMessage, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
		if err != nil {
			return err
		}
		routeMessages, err := route.ParseRIB(route.RIBTypeRoute, ribMessage)
		if err != nil {
			return err
		}
		index := defaultRouteInterfaceIndex(routeMessages)
		if index == 0 {
			return ErrNoRoute
		}
		defaultInterface, err = m.interfaceFinder.ByIndex(index)
		if err != nil {
			return E.Cause(err, "find updated interface index ", index)
		}
	}
	if defaultInterface == nil {
		return ErrNoRoute
	}
	oldInterface := m.defaultInterface.Swap(defaultInterface)
	if InterfaceChanged(oldInterface, defaultInterface) {
		var flags int
		if !m.underNetworkExtension && addedAddressFamily(oldInterface, defaultInterface) {
			flags = FlagAddressFamilyAdded
		}
		m.emit(defaultInterface, flags)
	}
	return nil
}

// DHCP and IPv6 router advertisements can complete in either order. Compare
// the rest of the interface as usual, including any change to its old network.
func addedAddressFamily(old, current *control.Interface) bool {
	if old == nil {
		return false
	}
	var has4, has6 bool
	for _, prefix := range old.Addresses {
		// InterfaceChanged groups IPv6 privacy addresses by /64. Existing
		// sockets still need the exact source they were using.
		if !slices.Contains(current.Addresses, prefix) {
			return false
		}
		addr := prefix.Addr()
		if addr.IsGlobalUnicast() {
			has4 = has4 || addr.Is4()
			has6 = has6 || addr.Is6()
		}
	}
	if has4 == has6 {
		return false
	}
	existing := *current
	existing.Addresses = common.Filter(current.Addresses, func(prefix netip.Prefix) bool {
		return !prefix.Addr().IsGlobalUnicast() || prefix.Addr().Is4() == has4
	})
	return len(existing.Addresses) < len(current.Addresses) && !InterfaceChanged(old, &existing)
}

func defaultRouteInterfaceIndex(messages []route.Message) int {
	var ipv6Index int
	for _, message := range messages {
		routeMessage, isRoute := message.(*route.RouteMessage)
		if !isRoute || len(routeMessage.Addrs) <= unix.RTAX_NETMASK ||
			routeMessage.Flags&(unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_IFSCOPE) != unix.RTF_UP|unix.RTF_GATEWAY {
			continue
		}
		switch destination := routeMessage.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			mask, ok := routeMessage.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr)
			if ok && destination.IP == [4]byte{} && mask.IP == [4]byte{} {
				return routeMessage.Index
			}
		case *route.Inet6Addr:
			mask, ok := routeMessage.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
			if ipv6Index == 0 && ok && destination.IP == [16]byte{} && mask.IP == [16]byte{} {
				ipv6Index = routeMessage.Index
			}
		}
	}
	return ipv6Index
}

func (m *defaultInterfaceMonitor) getDefaultInterfaceBySocket() (*control.Interface, error) {
	socketFd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	if err != nil {
		return nil, E.Cause(err, "create file descriptor")
	}
	defer unix.Close(socketFd)
	go unix.Connect(socketFd, &unix.SockaddrInet4{
		Addr: [4]byte{10, 255, 255, 255},
		Port: 80,
	})
	result := make(chan netip.Addr, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			sockname, sockErr := unix.Getsockname(socketFd)
			if sockErr != nil {
				break
			}
			sockaddr, isInet4Sockaddr := sockname.(*unix.SockaddrInet4)
			if !isInet4Sockaddr {
				break
			}
			addr := netip.AddrFrom4(sockaddr.Addr)
			if addr.IsUnspecified() {
				select {
				case <-done:
					break
				default:
					time.Sleep(10 * time.Millisecond)
					continue
				}
			}
			result <- addr
			break
		}
	}()
	var selectedAddr netip.Addr
	select {
	case selectedAddr = <-result:
	case <-time.After(time.Second):
		return nil, nil
	}
	return m.interfaceFinder.ByAddr(selectedAddr)
}

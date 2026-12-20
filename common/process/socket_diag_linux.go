//go:build linux

package process

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	sizeOfSocketDiagRequestData = 56
	sizeOfSocketDiagRequest     = syscall.SizeofNlMsghdr + sizeOfSocketDiagRequestData
	socketDiagResponseMinSize   = 72
	socketDiagByFamily          = 20
	socketDiagIPv6Only          = 11 // INET_DIAG_SKV6ONLY
	socketDiagTimeout           = 100 * time.Millisecond
)

type socketDiagConn struct {
	access   sync.Mutex
	family   uint8
	protocol uint8
	fd       int
	buffer   []byte
	closed   bool
}

type socketDiagEntry struct {
	source      netip.AddrPort
	destination netip.AddrPort
	uid         uint32
	inode       uint32
	ipv6Only    bool
}

func socketDiagConnIndex(family, protocol uint8) int {
	index := 0
	if protocol == syscall.IPPROTO_UDP {
		index += 2
	}
	if family == syscall.AF_INET6 {
		index++
	}
	return index
}

func socketDiagSettings(network string, source netip.AddrPort) (family, protocol uint8, err error) {
	switch network {
	case N.NetworkTCP:
		protocol = syscall.IPPROTO_TCP
	case N.NetworkUDP:
		protocol = syscall.IPPROTO_UDP
	default:
		return 0, 0, os.ErrInvalid
	}
	switch {
	case source.Addr().Is4():
		family = syscall.AF_INET
	case source.Addr().Is6():
		family = syscall.AF_INET6
	default:
		return 0, 0, os.ErrInvalid
	}
	return family, protocol, nil
}

func (c *socketDiagConn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	return c.closeLocked()
}

func (c *socketDiagConn) query(source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	c.access.Lock()
	defer c.access.Unlock()
	request := packSocketDiagRequest(c.family, c.protocol, source, destination, false)
	for range 2 {
		err = c.ensureOpenLocked()
		if err != nil {
			return 0, 0, E.Cause(err, "dial netlink")
		}
		inode, uid, err = querySocketDiag(c.fd, request)
		if err == nil || errors.Is(err, ErrNotFound) {
			return inode, uid, err
		}
		_ = c.closeLocked()
	}
	return 0, 0, err
}

func (c *socketDiagConn) ensureOpenLocked() error {
	if c.closed {
		return os.ErrClosed
	}
	if c.fd != -1 {
		return nil
	}
	fd, err := openSocketDiag()
	if err != nil {
		return err
	}
	c.fd = fd
	return nil
}

func openSocketDiag() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_INET_DIAG)
	if err != nil {
		return -1, err
	}
	timeout := syscall.NsecToTimeval(socketDiagTimeout.Nanoseconds())
	if err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &timeout); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if err = syscall.Connect(fd, &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Pid:    0,
		Groups: 0,
	}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (c *socketDiagConn) closeLocked() error {
	if c.fd == -1 {
		return nil
	}
	err := syscall.Close(c.fd)
	c.fd = -1
	return err
}

func packSocketDiagRequest(family, protocol byte, source netip.AddrPort, destination netip.AddrPort, dump bool) []byte {
	request := make([]byte, sizeOfSocketDiagRequest)

	binary.NativeEndian.PutUint32(request[0:4], sizeOfSocketDiagRequest)
	binary.NativeEndian.PutUint16(request[4:6], socketDiagByFamily)
	flags := uint16(syscall.NLM_F_REQUEST)
	if dump {
		flags |= syscall.NLM_F_DUMP
	}
	binary.NativeEndian.PutUint16(request[6:8], flags)
	binary.NativeEndian.PutUint32(request[8:12], 0)
	binary.NativeEndian.PutUint32(request[12:16], 0)

	request[16] = family
	request[17] = protocol
	request[18] = 0
	request[19] = 0
	if dump {
		binary.NativeEndian.PutUint32(request[20:24], 0xFFFFFFFF)
	}
	requestSource := source
	requestDestination := destination
	if protocol == syscall.IPPROTO_UDP && !dump && destination.IsValid() {
		// udp_dump_one expects the exact-match endpoints reversed for historical reasons.
		requestSource, requestDestination = destination, source
	}
	binary.BigEndian.PutUint16(request[24:26], requestSource.Port())
	binary.BigEndian.PutUint16(request[26:28], requestDestination.Port())
	if family == syscall.AF_INET6 {
		copy(request[28:44], requestSource.Addr().AsSlice())
		if requestDestination.IsValid() {
			copy(request[44:60], requestDestination.Addr().AsSlice())
		}
	} else {
		copy(request[28:32], requestSource.Addr().AsSlice())
		if requestDestination.IsValid() {
			copy(request[44:48], requestDestination.Addr().AsSlice())
		}
	}
	binary.NativeEndian.PutUint32(request[60:64], 0)
	binary.NativeEndian.PutUint64(request[64:72], 0xFFFFFFFFFFFFFFFF)
	return request
}

func querySocketDiag(fd int, request []byte) (inode, uid uint32, err error) {
	_, err = syscall.Write(fd, request)
	if err != nil {
		return 0, 0, E.Cause(err, "write netlink request")
	}
	buffer := make([]byte, 64<<10)
	n, err := syscall.Read(fd, buffer)
	if err != nil {
		return 0, 0, E.Cause(err, "read netlink response")
	}
	messages, err := syscall.ParseNetlinkMessage(buffer[:n])
	if err != nil {
		return 0, 0, E.Cause(err, "parse netlink message")
	}
	for _, message := range messages {
		switch message.Header.Type {
		case syscall.NLMSG_ERROR:
			err = unpackSocketDiagError(&message)
			if err != nil {
				return 0, 0, err
			}
		case socketDiagByFamily:
			entry, valid := unpackSocketDiagEntry(&message)
			if valid && (entry.inode != 0 || entry.uid != 0) {
				return entry.inode, entry.uid, nil
			}
		}
	}
	return 0, 0, ErrNotFound
}

// The dump only filters by port (inet_diag_dump_icsk, udp_dump), so every socket
// in the namespace with the requested local port is returned regardless of address.
// A dual-stack socket carrying a v4-mapped address is only listed under AF_INET6.
func dumpSocketDiag(family, protocol uint8, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	families := []uint8{family}
	if family == syscall.AF_INET {
		families = append(families, syscall.AF_INET6)
	}
	for _, dumpFamily := range families {
		inode, uid, err = dumpSocketDiagFamily(dumpFamily, protocol, source, destination)
		if err == nil || !errors.Is(err, ErrNotFound) {
			return inode, uid, err
		}
	}
	return 0, 0, ErrNotFound
}

func dumpSocketDiagFamily(family, protocol uint8, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	var localMatch, wildcardMatch socketDiagEntry
	fd, err := openSocketDiag()
	if err != nil {
		return 0, 0, E.Cause(err, "dial netlink")
	}
	defer syscall.Close(fd)
	err = walkSocketDiagFD(fd, make([]byte, 64<<10), family, protocol, source, func(entry socketDiagEntry) bool {
		if entry.source.Addr() == source.Addr() && (!destination.IsValid() || entry.destination == destination) {
			localMatch = entry
			return false
		}
		if protocol == syscall.IPPROTO_UDP {
			if localMatch == (socketDiagEntry{}) && entry.source.Addr() == source.Addr() {
				localMatch = entry
			}
			if wildcardMatch == (socketDiagEntry{}) && entry.source.Addr().IsUnspecified() {
				wildcardMatch = entry
			}
		}
		return true
	})
	if err != nil {
		return 0, 0, err
	}
	if localMatch.inode != 0 || localMatch.uid != 0 {
		return localMatch.inode, localMatch.uid, nil
	}
	if wildcardMatch.inode != 0 || wildcardMatch.uid != 0 {
		return wildcardMatch.inode, wildcardMatch.uid, nil
	}
	return 0, 0, ErrNotFound
}

// A reused connection must consume the complete dump before another query.
func (c *socketDiagConn) walk(source netip.AddrPort, visit func(socketDiagEntry)) error {
	c.access.Lock()
	defer c.access.Unlock()
	if err := c.ensureOpenLocked(); err != nil {
		return err
	}
	if c.buffer == nil {
		c.buffer = make([]byte, 64<<10)
	}
	err := walkSocketDiagFD(c.fd, c.buffer, c.family, c.protocol, source, func(entry socketDiagEntry) bool {
		visit(entry)
		return true
	})
	if err != nil {
		_ = c.closeLocked()
	}
	return err
}

func walkSocketDiagFD(fd int, buffer []byte, family, protocol uint8, source netip.AddrPort, visit func(socketDiagEntry) bool) error {
	_, err := syscall.Write(fd, packSocketDiagRequest(family, protocol, source, netip.AddrPort{}, true))
	if err != nil {
		return E.Cause(err, "write netlink request")
	}
	for {
		n, err := syscall.Read(fd, buffer)
		if err != nil {
			return E.Cause(err, "read netlink response")
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return E.Cause(err, "parse netlink message")
		}
		if len(messages) == 0 {
			return E.New("empty netlink response")
		}
		for _, message := range messages {
			if message.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return E.New("interrupted socket diag dump")
			}
			switch message.Header.Type {
			case syscall.NLMSG_DONE:
				if len(message.Data) >= 4 {
					return unpackSocketDiagError(&message)
				}
				return nil
			case syscall.NLMSG_ERROR:
				if err := unpackSocketDiagError(&message); err != nil {
					return err
				}
			case socketDiagByFamily:
				entry, valid := unpackSocketDiagEntry(&message)
				if valid && (entry.inode != 0 || entry.uid != 0) && entry.source.Port() == source.Port() && !visit(entry) {
					return nil
				}
			}
		}
	}
}

func unpackSocketDiagEntry(msg *syscall.NetlinkMessage) (socketDiagEntry, bool) {
	if len(msg.Data) < socketDiagResponseMinSize {
		return socketDiagEntry{}, false
	}
	data := msg.Data
	var sourceAddr, destinationAddr netip.Addr
	switch data[0] {
	case syscall.AF_INET:
		sourceAddr = netip.AddrFrom4([4]byte(data[8:12]))
		destinationAddr = netip.AddrFrom4([4]byte(data[24:28]))
	case syscall.AF_INET6:
		sourceAddr = netip.AddrFrom16([16]byte(data[8:24])).Unmap()
		destinationAddr = netip.AddrFrom16([16]byte(data[24:40])).Unmap()
	default:
		return socketDiagEntry{}, false
	}
	entry := socketDiagEntry{
		source:      netip.AddrPortFrom(sourceAddr, binary.BigEndian.Uint16(data[4:6])),
		destination: netip.AddrPortFrom(destinationAddr, binary.BigEndian.Uint16(data[6:8])),
		uid:         binary.NativeEndian.Uint32(data[64:68]),
		inode:       binary.NativeEndian.Uint32(data[68:72]),
	}
	if data[0] == syscall.AF_INET6 && entry.source.Addr().IsUnspecified() {
		for attrs := data[socketDiagResponseMinSize:]; len(attrs) >= 4; {
			length := int(binary.NativeEndian.Uint16(attrs[:2]))
			if length < 4 || length > len(attrs) {
				break
			}
			if length >= 5 && binary.NativeEndian.Uint16(attrs[2:4]) == socketDiagIPv6Only {
				entry.ipv6Only = attrs[4] != 0
				break
			}
			padded := (length + 3) &^ 3
			if padded > len(attrs) {
				break
			}
			attrs = attrs[padded:]
		}
	}
	return entry, true
}

func unpackSocketDiagError(msg *syscall.NetlinkMessage) error {
	if len(msg.Data) < 4 {
		return E.New("netlink message: NLMSG_ERROR")
	}
	errno := int32(binary.NativeEndian.Uint32(msg.Data[:4]))
	if errno == 0 {
		return nil
	}
	if errno < 0 {
		errno = -errno
	}
	sysErr := syscall.Errno(errno)
	switch sysErr {
	case syscall.ENOENT, syscall.ESRCH:
		return ErrNotFound
	default:
		return E.Cause(sysErr, "netlink message")
	}
}

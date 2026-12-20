//go:build darwin

package process

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/unix"
)

const (
	darwinSnapshotTTL = 200 * time.Millisecond

	darwinXinpgenSize         = 24
	darwinXsocketOffset       = 104
	darwinXinpcbForeignPort   = 16
	darwinXinpcbLocalPort     = 18
	darwinXinpcbVFlag         = 44
	darwinXinpcbForeignAddr   = 48
	darwinXinpcbLocalAddr     = 64
	darwinXinpcbIPv4Addr      = 12
	darwinXsocketUID          = 64
	darwinXsocketLastPID      = 68
	darwinXsocketEffectivePID = 72
	darwinTCPExtraStructSize  = 208
)

type darwinConnectionEntry struct {
	localAddr    netip.Addr
	remoteAddr   netip.Addr
	localPort    uint16
	remotePort   uint16
	pid          uint32
	effectivePid uint32
	uid          int32
	socket       darwinSocketRef
	conflict     *darwinSocketRef
}

type darwinConnectionMatchKind uint8

const (
	darwinConnectionMatchExact darwinConnectionMatchKind = iota
	darwinConnectionMatchLocalFallback
	darwinConnectionMatchWildcardFallback
)

type darwinSnapshot struct {
	createdAt time.Time
	entries   []darwinConnectionEntry
}

type darwinConnectionFinder struct {
	access    sync.Mutex
	ttl       time.Duration
	snapshots map[string]darwinSnapshot
	builder   func(string) (darwinSnapshot, error)
}

var sharedDarwinConnectionFinder = newDarwinConnectionFinder(darwinSnapshotTTL)

func newDarwinConnectionFinder(ttl time.Duration) *darwinConnectionFinder {
	return &darwinConnectionFinder{
		ttl:       ttl,
		snapshots: make(map[string]darwinSnapshot),
		builder:   buildDarwinSnapshot,
	}
}

func FindDarwinConnectionOwner(network string, source netip.AddrPort, destination netip.AddrPort) (*adapter.ConnectionOwner, error) {
	return sharedDarwinConnectionFinder.find(network, source, destination, false)
}

func (f *darwinConnectionFinder) find(network string, source netip.AddrPort, destination netip.AddrPort, fresh bool) (*adapter.ConnectionOwner, error) {
	networkName := N.NetworkName(network)
	source = normalizeDarwinAddrPort(source)
	destination = normalizeDarwinAddrPort(destination)
	var lastOwner *adapter.ConnectionOwner
	for attempt := range 2 {
		var snapshot darwinSnapshot
		var fromCache bool
		// The PCB's last PID cannot show a handoff or concurrent holders.
		// For a fresh same-user lookup use the current descriptors alone.
		if fresh {
			snapshot.entries = appendDarwinUserSockets(nil, networkName, uint32(os.Getpid()))
		} else {
			var err error
			snapshot, fromCache, err = f.loadSnapshot(networkName, source, destination, attempt > 0)
			if err != nil {
				return nil, err
			}
		}
		entry, matchKind, err := matchDarwinConnectionEntry(snapshot.entries, networkName, source, destination)
		if err != nil {
			if fresh && networkName == N.NetworkUDP && entry.conflict != nil {
				// Either holder may keep a duplicate after the other exits.
				// Both must still be present to reuse the ambiguous verdict.
				a, b := entry.socket, *entry.conflict
				return &adapter.ConnectionOwner{UserId: -1, RelayOwnerValid: func() bool {
					return a.valid() && b.valid()
				}}, nil
			}
			if err == ErrNotFound && fromCache {
				continue
			}
			return nil, err
		}
		if fromCache && matchKind != darwinConnectionMatchExact {
			continue
		}
		owner := &adapter.ConnectionOwner{
			UserId: entry.uid,
		}
		if fresh && networkName == N.NetworkUDP {
			owner.RelayOwnerValid = entry.socket.valid
		}
		lastOwner = owner
		if entry.pid == 0 {
			return owner, nil
		}
		processPath, err := getExecPathFromPID(entry.pid)
		if err == nil {
			owner.ProcessID = entry.pid
			owner.ProcessPaths = []string{processPath}
			if entry.effectivePid != 0 && entry.effectivePid != entry.pid {
				effectivePath, effectiveErr := getExecPathFromPID(entry.effectivePid)
				if effectiveErr == nil {
					owner.ProcessID = entry.effectivePid
					owner.ProcessPaths = []string{effectivePath, processPath}
				}
			}
			return owner, nil
		}
		if fromCache {
			continue
		}
		return owner, nil
	}
	if lastOwner != nil {
		return lastOwner, nil
	}
	return nil, ErrNotFound
}

func (f *darwinConnectionFinder) resetCache() {
	f.access.Lock()
	defer f.access.Unlock()
	clear(f.snapshots)
}

func (f *darwinConnectionFinder) loadSnapshot(network string, source, destination netip.AddrPort, forceRefresh bool) (darwinSnapshot, bool, error) {
	f.access.Lock()
	defer f.access.Unlock()
	if !forceRefresh {
		if snapshot, loaded := f.snapshots[network]; loaded && time.Since(snapshot.createdAt) < f.ttl {
			return snapshot, true, nil
		}
	}
	snapshot, err := f.builder(network)
	if err != nil {
		return darwinSnapshot{}, false, err
	}
	// An unprivileged macOS process may only see its own sockets in
	// pcblist_n. Check the requested tuple before walking same-user FDs.
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		entry, _, matchErr := matchDarwinConnectionEntry(snapshot.entries, network, source, destination)
		self := uint32(os.Getpid())
		if matchErr == ErrNotFound || network == N.NetworkUDP && entry.pid == self {
			snapshot.entries = appendDarwinUserSockets(snapshot.entries, network, self)
			snapshot.createdAt = time.Now()
		}
	}
	f.snapshots[network] = snapshot
	return snapshot, false, nil
}

func buildDarwinSnapshot(network string) (darwinSnapshot, error) {
	spath, itemSize, err := darwinSnapshotSettings(network)
	if err != nil {
		return darwinSnapshot{}, err
	}
	value, err := unix.SysctlRaw(spath)
	if err != nil {
		return darwinSnapshot{}, err
	}
	return darwinSnapshot{
		createdAt: time.Now(),
		entries:   parseDarwinSnapshot(value, itemSize),
	}, nil
}

func darwinSnapshotSettings(network string) (string, int, error) {
	itemSize := structSize
	switch network {
	case N.NetworkTCP:
		return "net.inet.tcp.pcblist_n", itemSize + darwinTCPExtraStructSize, nil
	case N.NetworkUDP:
		return "net.inet.udp.pcblist_n", itemSize, nil
	default:
		return "", 0, os.ErrInvalid
	}
}

func parseDarwinSnapshot(buf []byte, itemSize int) []darwinConnectionEntry {
	entries := make([]darwinConnectionEntry, 0, (len(buf)-darwinXinpgenSize)/itemSize)
	for i := darwinXinpgenSize; i+itemSize <= len(buf); i += itemSize {
		inp := i
		so := i + darwinXsocketOffset
		entry, ok := parseDarwinConnectionEntry(buf[inp:so], buf[so:so+structSize-darwinXsocketOffset])
		if ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func parseDarwinConnectionEntry(inp []byte, so []byte) (darwinConnectionEntry, bool) {
	if len(inp) < darwinXsocketOffset || len(so) < structSize-darwinXsocketOffset {
		return darwinConnectionEntry{}, false
	}
	entry := darwinConnectionEntry{
		remotePort:   binary.BigEndian.Uint16(inp[darwinXinpcbForeignPort : darwinXinpcbForeignPort+2]),
		localPort:    binary.BigEndian.Uint16(inp[darwinXinpcbLocalPort : darwinXinpcbLocalPort+2]),
		pid:          binary.NativeEndian.Uint32(so[darwinXsocketLastPID : darwinXsocketLastPID+4]),
		effectivePid: binary.NativeEndian.Uint32(so[darwinXsocketEffectivePID : darwinXsocketEffectivePID+4]),
		uid:          int32(binary.NativeEndian.Uint32(so[darwinXsocketUID : darwinXsocketUID+4])),
	}
	flag := inp[darwinXinpcbVFlag]
	switch {
	case flag&0x1 != 0:
		entry.remoteAddr = netip.AddrFrom4([4]byte(inp[darwinXinpcbForeignAddr+darwinXinpcbIPv4Addr : darwinXinpcbForeignAddr+darwinXinpcbIPv4Addr+4]))
		entry.localAddr = netip.AddrFrom4([4]byte(inp[darwinXinpcbLocalAddr+darwinXinpcbIPv4Addr : darwinXinpcbLocalAddr+darwinXinpcbIPv4Addr+4]))
		return entry, true
	case flag&0x2 != 0:
		entry.remoteAddr = netip.AddrFrom16([16]byte(inp[darwinXinpcbForeignAddr : darwinXinpcbForeignAddr+16]))
		entry.localAddr = netip.AddrFrom16([16]byte(inp[darwinXinpcbLocalAddr : darwinXinpcbLocalAddr+16]))
		return entry, true
	default:
		return darwinConnectionEntry{}, false
	}
}

func matchDarwinConnectionEntry(entries []darwinConnectionEntry, network string, source netip.AddrPort, destination netip.AddrPort) (darwinConnectionEntry, darwinConnectionMatchKind, error) {
	sourceAddr := source.Addr()
	if !sourceAddr.IsValid() {
		return darwinConnectionEntry{}, darwinConnectionMatchExact, os.ErrInvalid
	}
	var best darwinConnectionEntry
	var found bool
	var kind darwinConnectionMatchKind
	for _, entry := range entries {
		if entry.localPort != source.Port() || sourceAddr.BitLen() != entry.localAddr.BitLen() {
			continue
		}
		var match darwinConnectionMatchKind
		switch {
		case entry.localAddr == sourceAddr && (!destination.IsValid() || entry.remotePort == destination.Port() && entry.remoteAddr == destination.Addr()):
			match = darwinConnectionMatchExact
		case network != N.NetworkUDP || runtime.GOOS == "darwin" && entry.remotePort != 0:
			continue
		case entry.localAddr == sourceAddr:
			match = darwinConnectionMatchLocalFallback
		case entry.localAddr.IsUnspecified():
			match = darwinConnectionMatchWildcardFallback
		default:
			continue
		}
		// Unconnected UDP sockets, including wildcard bindings, can send
		// the same tuple as a connected socket. Ranking cannot identify a sender.
		if runtime.GOOS == "darwin" && found && (best.pid != entry.pid || best.effectivePid != entry.effectivePid || best.uid != entry.uid) {
			if network == N.NetworkUDP && best.socket.pid != 0 && entry.socket.pid != 0 {
				other := entry.socket
				return darwinConnectionEntry{socket: best.socket, conflict: &other}, darwinConnectionMatchExact, ErrNotFound
			}
			return darwinConnectionEntry{}, darwinConnectionMatchExact, ErrNotFound
		}
		if !found || match < kind {
			best, kind, found = entry, match, true
		}
	}
	if found {
		return best, kind, nil
	}
	return darwinConnectionEntry{}, darwinConnectionMatchExact, ErrNotFound
}

func normalizeDarwinAddrPort(addrPort netip.AddrPort) netip.AddrPort {
	if !addrPort.IsValid() {
		return addrPort
	}
	return netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
}

func darwinProcInfo(call, pid, flavor, arg uintptr, buf []byte) (int, error) {
	n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO, call, pid, flavor, arg,
		uintptr(unsafe.Pointer(unsafe.SliceData(buf))), uintptr(len(buf)))
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func getExecPathFromPID(pid uint32) (string, error) {
	const procPIDPathInfo = 0xb
	buf := make([]byte, 1024)
	_, err := darwinProcInfo(2, uintptr(pid), procPIDPathInfo, 0, buf)
	if err != nil {
		return "", err
	}
	return unix.ByteSliceToString(buf), nil
}

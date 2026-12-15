package process

import (
	"encoding/binary"
	"net/netip"
	"os"
	"syscall"

	N "github.com/sagernet/sing/common/network"
)

type darwinSocketRef struct {
	pid, fd uint32
	handle  uint64
	shared  bool
}

func readDarwinSocket(pid, fd uint32, info *[792]byte) (darwinSocketRef, bool) {
	const pidFDInfo, socketInfo, procFPShared = 3, 3, 1
	length, err := darwinProcInfo(pidFDInfo, uintptr(pid), socketInfo, uintptr(fd), info[:])
	if err != nil || length != len(info) {
		return darwinSocketRef{}, false
	}
	// socket_fdinfo: proc_fileinfo.fi_status and the opaque socket_info.soi_so.
	return darwinSocketRef{
		pid: pid, fd: fd,
		handle: binary.NativeEndian.Uint64(info[160:]),
		shared: binary.NativeEndian.Uint32(info[4:])&procFPShared != 0,
	}, true
}

func (s darwinSocketRef) valid() bool {
	var info [792]byte
	current, ok := readDarwinSocket(s.pid, s.fd, &info)
	return ok && current == s
}

// libproc uses the same proc_info syscall as the executable lookup. Only
// request the effective user's processes. Paths are read for the winner only.
func appendDarwinUserSockets(entries []darwinConnectionEntry, network string, self uint32) []darwinConnectionEntry {
	const (
		listPIDs     = 1
		uidOnly      = 4
		pidInfo      = 2
		listFDs      = 1
		fdTypeSocket = 2
	)
	uid := os.Geteuid()
	size, err := darwinProcInfo(listPIDs, uidOnly, uintptr(uid), 0, nil)
	if err != nil || size == 0 {
		return entries
	}
	pids := make([]byte, size)
	n, err := darwinProcInfo(listPIDs, uidOnly, uintptr(uid), 0, pids)
	if err != nil {
		return entries
	}
	protocol := uint32(syscall.IPPROTO_TCP)
	if network == N.NetworkUDP {
		protocol = syscall.IPPROTO_UDP
	}
	// sys/proc_info.h: proc_fdinfo is a descriptor and a type (32 bits each).
	fds := make([]byte, 128*8)
	var info [792]byte // socket_fdinfo on Darwin arm64 and amd64
	for i := 0; i+4 <= n; i += 4 {
		pid := binary.NativeEndian.Uint32(pids[i:])
		if pid == 0 || pid == self {
			continue
		}
		count, err := darwinProcInfo(pidInfo, uintptr(pid), listFDs, 0, fds)
		if err != nil {
			continue // process exited or its descriptors are not readable
		}
		if count == len(fds) {
			size, err = darwinProcInfo(pidInfo, uintptr(pid), listFDs, 0, nil)
			if err != nil || size == 0 {
				continue
			}
			fds = make([]byte, size)
			count, err = darwinProcInfo(pidInfo, uintptr(pid), listFDs, 0, fds)
			if err != nil {
				continue
			}
		}
		for j := 0; j+8 <= count; j += 8 {
			if binary.NativeEndian.Uint32(fds[j+4:]) != fdTypeSocket {
				continue
			}
			fd := binary.NativeEndian.Uint32(fds[j:])
			socket, ok := readDarwinSocket(pid, fd, &info)
			if !ok || binary.NativeEndian.Uint32(info[180:]) != protocol {
				continue
			}
			// socket_info.soi_proto: TCP and UDP share the in_sockinfo prefix.
			entry := darwinConnectionEntry{
				pid: pid, uid: int32(uid), socket: socket,
				remotePort: binary.BigEndian.Uint16(info[264:]),
				localPort:  binary.BigEndian.Uint16(info[268:]),
			}
			// insi_vflag can advertise both families on a dual-stack socket.
			flags := info[288]
			if flags&1 != 0 {
				entry.remoteAddr = netip.AddrFrom4([4]byte(info[308:312]))
				entry.localAddr = netip.AddrFrom4([4]byte(info[324:328]))
				entries = append(entries, entry)
			}
			if flags&2 != 0 {
				entry.remoteAddr = netip.AddrFrom16([16]byte(info[296:312])).Unmap()
				entry.localAddr = netip.AddrFrom16([16]byte(info[312:328])).Unmap()
				entries = append(entries, entry)
			}
		}
	}
	return entries
}

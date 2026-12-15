//go:build linux

package process

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

const (
	pathProc = "/proc"

	processPathsAllUsers = ^uint32(0)
	udpHolderRefresh     = 200 * time.Millisecond
)

var _ Searcher = (*linuxSearcher)(nil)

type linuxSearcher struct {
	logger           log.ContextLogger
	packageManager   tun.PackageManager
	diagConns        [4]*socketDiagConn
	scanAccess       sync.Mutex
	processPathCache *freelru.Cache[uint32, *uidProcessPaths]
	missingPaths     *freelru.Cache[[2]uint32, struct{}]
}

type socketHolder struct {
	fd, exe, exeLink string
}

type socketPaths struct {
	paths   []string
	holders []socketHolder
}

func (p socketPaths) uniquePath() string {
	if len(p.paths) == 1 {
		return p.paths[0]
	}
	return ""
}

// A socket may change hands without changing its inode. Rebuild the
// snapshot only when a recorded descriptor no longer refers to it.
func (p socketPaths) stillHeld(inode uint32) bool {
	for _, holder := range p.holders {
		if !holder.holds(inode) || !holder.sameExecutable() {
			return false
		}
	}
	return true
}

func (h socketHolder) holds(inode uint32) bool {
	var link [32]byte
	n, err := syscall.Readlink(h.fd, link[:])
	if err != nil {
		return false
	}
	current, ok := parseSocketInode(link[:n])
	return ok && current == inode
}

// exec can preserve the descriptor while changing the process policy.
func (h socketHolder) sameExecutable() bool {
	var exeLink [512]byte
	n, err := syscall.Readlink(h.exeLink, exeLink[:])
	if err != nil {
		return false
	}
	if n == len(exeLink) {
		path, err := os.Readlink(h.exeLink)
		return err == nil && strings.TrimSuffix(path, " (deleted)") == h.exe
	}
	return strings.TrimSuffix(string(exeLink[:n]), " (deleted)") == h.exe
}

func (p socketPaths) ownerCheck(inode uint32) func() bool {
	var current atomic.Pointer[socketPaths]
	current.Store(&p)
	return func() bool {
		snapshot := current.Load()
		if snapshot.stillHeld(inode) {
			return true
		}
		// dup can move a live socket to another fd. Look only in the
		// recorded processes, and keep their original executable identity.
		refreshed := socketPaths{holders: slices.Clone(snapshot.holders)}
		for i, holder := range refreshed.holders {
			if !holder.sameExecutable() {
				return false
			}
			if holder.holds(inode) {
				continue
			}
			dir := filepath.Dir(holder.fd)
			fds, err := os.ReadDir(dir)
			if err != nil {
				return false
			}
			for _, fd := range fds {
				holder.fd = filepath.Join(dir, fd.Name())
				if holder.holds(inode) {
					refreshed.holders[i] = holder
					break
				}
			}
		}
		if !refreshed.stillHeld(inode) {
			return false
		}
		current.CompareAndSwap(snapshot, &refreshed)
		return true
	}
}

type uidProcessPaths struct {
	started time.Time
	entries map[uint32]socketPaths
}

type udpSocketOwner struct {
	bindings map[uint32]uint32
	checked  time.Time
	uid      int32
	path     string
	checks   []func() bool
}

func (o *udpSocketOwner) stillHeld() bool {
	for _, check := range o.checks {
		if !check() {
			return false
		}
	}
	return true
}

func NewSearcher(config Config) (Searcher, error) {
	processPathCache := common.Must1(freelru.New[uint32, *uidProcessPaths](64, maphash.NewHasher[uint32]().Hash32, true))
	processPathCache.SetLifetime(time.Second)
	searcher := &linuxSearcher{
		logger:           config.Logger,
		packageManager:   config.PackageManager,
		processPathCache: processPathCache,
	}
	if !C.IsAndroid {
		searcher.missingPaths = common.Must1(freelru.New[[2]uint32, struct{}](256, maphash.NewHasher[[2]uint32]().Hash32, false))
		searcher.missingPaths.SetLifetime(200 * time.Millisecond)
	}
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		for _, protocol := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			searcher.diagConns[socketDiagConnIndex(family, protocol)] = &socketDiagConn{
				family:   family,
				protocol: protocol,
				fd:       -1,
			}
		}
	}
	return searcher, nil
}

func (*linuxSearcher) RecheckSocketOwner(bool) bool { return !C.IsAndroid }

func (s *linuxSearcher) ResetCache() {
	s.scanAccess.Lock()
	defer s.scanAccess.Unlock()
	s.processPathCache.Purge()
	if !C.IsAndroid {
		s.missingPaths.Purge()
	}
}

func (s *linuxSearcher) Close() error {
	var errs []error
	for _, conn := range s.diagConns {
		if conn == nil {
			continue
		}
		errs = append(errs, conn.Close())
	}
	return E.Errors(errs...)
}

func (s *linuxSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	if !C.IsAndroid && network == N.NetworkUDP {
		source = netip.AddrPortFrom(source.Addr().Unmap().WithZone(""), source.Port())
		owner, err := s.readUDPSocketOwner(source, level, time.Now())
		if err != nil {
			return nil, err
		}
		info := &adapter.ConnectionOwner{UserId: owner.uid}
		if owner.path != "" {
			info.ProcessPaths = []string{owner.path}
		}
		// A new bind can change the sender while every old descriptor remains
		// valid. Check this port even within a burst. Only the more expensive
		// search for additional holders of an existing file is periodic.
		var mu sync.Mutex
		valid := func(checkBindings bool) bool {
			mu.Lock()
			defer mu.Unlock()
			if !owner.stillHeld() {
				return false
			}
			if len(owner.bindings) == 0 || level < FindLevelPath || time.Since(owner.checked) < udpHolderRefresh {
				if checkBindings {
					candidates, err := s.udpSocketCandidates(source)
					if err != nil || !maps.Equal(candidates, owner.bindings) {
						return false
					}
				}
			} else {
				current, err := s.readUDPSocketOwner(source, level, time.Now().Add(-udpHolderRefresh))
				if err != nil || current.path != owner.path || !maps.Equal(current.bindings, owner.bindings) {
					return false
				}
				owner = current
			}
			// Even a periodic refresh can reuse an earlier scan. Reject a
			// newer conflicting observation, including a TCP lookup for this
			// UID. A missing entry alone does not identify the holder.
			if owner.path == "" {
				return true
			}
			for inode, uid := range owner.bindings {
				for _, key := range [...]uint32{processPathsAllUsers, uid} {
					latest, ok := s.processPathCache.Peek(key)
					if !ok || !latest.started.After(owner.checked) {
						continue
					}
					if row, found := latest.entries[inode]; found && row.uniquePath() != owner.path {
						return false
					}
				}
			}
			return true
		}
		info.SocketOwnerValid = func() bool { return valid(true) }
		// An established SOCKS relay watches its recorded descriptors and
		// newer observations. Reuse the periodic refresh for additional
		// bindings instead of dumping the UDP tables on every datagram.
		if len(owner.bindings) > 0 && level >= FindLevelPath {
			info.RelayOwnerValid = func() bool { return valid(false) }
		}
		return info, nil
	}
	inode, uid, err := s.resolveSocketByNetlink(network, source, destination)
	if err != nil {
		return nil, err
	}
	processInfo := &adapter.ConnectionOwner{
		UserId: int32(uid),
	}
	if level >= FindLevelPath {
		if since, fresh := ctx.Value(freshSocketPathsKey{}).(time.Time); fresh && !C.IsAndroid && network == N.NetworkTCP {
			snapshot, err := s.processPathsSince(since)
			if err != nil {
				s.logger.DebugContext(ctx, "find process path: ", err)
			} else if path := snapshot.entries[inode].uniquePath(); path != "" {
				processInfo.ProcessPaths = []string{path}
			}
		} else {
			socket, err := s.findProcessPaths(inode, uid)
			if err != nil {
				s.logger.DebugContext(ctx, "find process path: ", err)
			} else if C.IsAndroid {
				processInfo.ProcessPaths = common.Filter(socket.paths, func(processPath string) bool {
					return !strings.HasPrefix(processPath, "/system/bin/app_process")
				})
			} else {
				processInfo.ProcessPaths = socket.paths
			}
		}
	}
	if s.packageManager != nil {
		appID := uid % 100000
		var packageNames []string
		if sharedPackage, loaded := s.packageManager.SharedPackageByID(appID); loaded {
			packageNames = append(packageNames, sharedPackage)
		}
		if packages, loaded := s.packageManager.PackagesByID(appID); loaded {
			packageNames = append(packageNames, packages...)
		}
		processInfo.PackageNames = common.Uniq(packageNames)
	}
	return processInfo, nil
}

func (s *linuxSearcher) udpSocketCandidates(source netip.AddrPort) (map[uint32]uint32, error) {
	family, protocol, err := socketDiagSettings(N.NetworkUDP, source)
	if err != nil {
		return nil, err
	}
	candidates := make(map[uint32]uint32)
	visit := func(entry socketDiagEntry) {
		local := entry.source.Addr()
		dualStack := local.Is6() && source.Addr().Is4() && !entry.ipv6Only
		matchesWildcard := local.IsUnspecified() && (local.BitLen() == source.Addr().BitLen() || dualStack)
		// A connected UDP socket can override its default peer with sendto.
		if local == source.Addr() || matchesWildcard {
			candidates[entry.inode] = entry.uid
		}
	}
	if err := s.diagConns[socketDiagConnIndex(family, protocol)].walk(source, visit); err != nil {
		return nil, err
	}
	// AF_INET6 also contains dual-stack senders using an IPv4 endpoint.
	if family == syscall.AF_INET {
		if err := s.diagConns[socketDiagConnIndex(syscall.AF_INET6, protocol)].walk(source, visit); err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return candidates, nil
}

func (s *linuxSearcher) readUDPSocketOwner(source netip.AddrPort, level FindLevel, since time.Time) (*udpSocketOwner, error) {
	candidates, err := s.udpSocketCandidates(source)
	if err != nil {
		return nil, err
	}
	// An empty port is an observed state. Keep its owner check so that
	// a later bind cannot inherit the first packet's fallback route.
	if len(candidates) == 0 {
		return &udpSocketOwner{uid: -1}, nil
	}
	owner := &udpSocketOwner{bindings: candidates}
	var pathsByInode map[uint32]socketPaths
	if level >= FindLevelPath {
		// Even if /proc is unavailable, netlink can still provide the UID.
		snapshot, _ := s.processPathsSince(since)
		owner.checked, pathsByInode = snapshot.started, snapshot.entries
	}
	first := true
	for inode, uid := range candidates {
		paths := pathsByInode[inode]
		var path string
		if len(paths.holders) > 0 {
			owner.checks = append(owner.checks, paths.ownerCheck(inode))
			path = paths.uniquePath()
		}
		if first {
			owner.uid, owner.path = int32(uid), path
			first = false
		} else {
			if owner.uid != int32(uid) {
				owner.uid = -1
			}
			if owner.path != path {
				owner.path = ""
			}
		}
	}
	return owner, nil
}

func (s *linuxSearcher) processPathsSince(since time.Time) (*uidProcessPaths, error) {
	// SCM_RIGHTS can add a holder while all earlier descriptors remain
	// valid. A query can share a concurrent scan started after its admission.
	s.scanAccess.Lock()
	defer s.scanAccess.Unlock()
	if snapshot, ok := s.processPathCache.Get(processPathsAllUsers); ok && !snapshot.started.Before(since) {
		return snapshot, nil
	}
	return s.scanProcessPaths(processPathsAllUsers)
}

func (s *linuxSearcher) scanProcessPaths(uid uint32) (*uidProcessPaths, error) {
	snapshot := &uidProcessPaths{started: time.Now()}
	var err error
	snapshot.entries, err = buildProcessPaths(uid)
	if err == nil {
		s.processPathCache.Add(uid, snapshot)
	}
	return snapshot, err
}

func (s *linuxSearcher) resolveSocketByNetlink(network string, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	family, protocol, err := socketDiagSettings(network, source)
	if err != nil {
		return 0, 0, err
	}
	conn := s.diagConns[socketDiagConnIndex(family, protocol)]
	if conn == nil {
		return 0, 0, E.New("missing socket diag connection for family=", family, " protocol=", protocol)
	}
	if destination.IsValid() && source.Addr().BitLen() == destination.Addr().BitLen() {
		inode, uid, err = conn.query(source, destination)
		if err == nil {
			return inode, uid, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return 0, 0, err
		}
	}
	return dumpSocketDiag(family, protocol, source, destination)
}

// The socket keeps the uid it was created with, while /proc reflects the
// current uid of the process, so a socket created before a privilege drop
// only appears under a scan of all users. On Android, netd chowns the DNS
// sockets it opens on behalf of an app to the app's uid.
func (s *linuxSearcher) findProcessPaths(targetInode, uid uint32) (socketPaths, error) {
	scanUIDs := []uint32{uid}
	if !C.IsAndroid {
		scanUIDs = append(scanUIDs, processPathsAllUsers)
	}
	for _, scanUID := range scanUIDs {
		paths, err := s.pathsForUID(scanUID, targetInode)
		if err != nil || len(paths.paths) > 0 {
			return paths, err
		}
	}
	return socketPaths{}, E.New("process of uid(", uid, "), inode(", targetInode, ") not found")
}

func (s *linuxSearcher) pathsForUID(uid, inode uint32) (socketPaths, error) {
	// Keep hits concurrent. After a cold miss, check the snapshot published
	// by a preceding scan before walking /proc again.
	if paths, ok := s.cachedPaths(uid, inode); ok {
		return paths, nil
	}
	s.scanAccess.Lock()
	defer s.scanAccess.Unlock()
	if paths, ok := s.cachedPaths(uid, inode); ok {
		return paths, nil
	}
	snapshot, err := s.scanProcessPaths(uid)
	if err != nil {
		return socketPaths{}, err
	}
	row := snapshot.entries[inode]
	// Cache only an observed miss, not every inode absent from a snapshot.
	// Another socket reusing the same addresses has its own inode.
	if !C.IsAndroid && len(row.paths) == 0 {
		s.missingPaths.Add([2]uint32{uid, inode}, struct{}{})
	}
	return row, nil
}

func (s *linuxSearcher) cachedPaths(uid, inode uint32) (socketPaths, bool) {
	if cached, ok := s.processPathCache.Get(uid); ok {
		if row, found := cached.entries[inode]; found {
			return row, row.stillHeld(inode)
		}
	}
	if !C.IsAndroid {
		_, missed := s.missingPaths.Get([2]uint32{uid, inode})
		return socketPaths{}, missed
	}
	return socketPaths{}, false
}

func buildProcessPaths(uid uint32) (map[uint32]socketPaths, error) {
	files, err := os.ReadDir(pathProc)
	if err != nil {
		return nil, err
	}
	buffer := make([]byte, syscall.PathMax)
	processPaths := make(map[uint32]socketPaths)
	for _, file := range files {
		if !file.IsDir() || !isPid(file.Name()) {
			continue
		}
		if uid != processPathsAllUsers {
			info, err := file.Info()
			if err != nil {
				if isIgnorableProcError(err) {
					continue
				}
				return nil, err
			}
			if info.Sys().(*syscall.Stat_t).Uid != uid {
				continue
			}
		}
		processPath := filepath.Join(pathProc, file.Name())
		fdPath := filepath.Join(processPath, "fd")
		exeLink := filepath.Join(processPath, "exe")
		exePath, err := os.Readlink(exeLink)
		if err != nil {
			if isIgnorableProcError(err) {
				continue
			}
			return nil, err
		}
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		fds, err := os.ReadDir(fdPath)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			filename := filepath.Join(fdPath, fd.Name())
			n, err := syscall.Readlink(filename, buffer)
			if err != nil {
				continue
			}
			inode, ok := parseSocketInode(buffer[:n])
			if !ok {
				continue
			}
			row := processPaths[inode]
			// Different processes can start with the same executable and
			// exec independently. Keep one descriptor per process and socket.
			if !C.IsAndroid {
				if count := len(row.holders); count > 0 && filepath.Dir(row.holders[count-1].fd) == fdPath {
					continue
				}
				row.holders = append(row.holders, socketHolder{fd: filename, exe: exePath, exeLink: exeLink})
			}
			if !slices.Contains(row.paths, exePath) {
				row.paths = append(row.paths, exePath)
			}
			processPaths[inode] = row
		}
	}
	return processPaths, nil
}

func isIgnorableProcError(err error) bool {
	return os.IsNotExist(err) || os.IsPermission(err)
}

func parseSocketInode(link []byte) (uint32, bool) {
	const socketPrefix = "socket:["
	if len(link) <= len(socketPrefix) || string(link[:len(socketPrefix)]) != socketPrefix || link[len(link)-1] != ']' {
		return 0, false
	}
	var inode uint64
	for _, char := range link[len(socketPrefix) : len(link)-1] {
		if char < '0' || char > '9' {
			return 0, false
		}
		inode = inode*10 + uint64(char-'0')
		if inode > uint64(^uint32(0)) {
			return 0, false
		}
	}
	return uint32(inode), true
}

func isPid(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return !unicode.IsDigit(r)
	}) == -1
}

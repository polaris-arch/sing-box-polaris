//go:build linux

package process

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

const (
	pathProc = "/proc"

	processPathsAllUsers = ^uint32(0)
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
	fd, exe string
}

type socketPaths struct {
	paths   []string
	holders []socketHolder
}

// A socket may change hands without changing its inode. Rebuild the
// snapshot only when a recorded descriptor no longer refers to it.
func (p socketPaths) stillHeld(inode uint32) bool {
	for _, holder := range p.holders {
		link, err := os.Readlink(holder.fd)
		if err != nil {
			return false
		}
		if current, ok := parseSocketInode([]byte(link)); !ok || current != inode {
			return false
		}
		// exec can preserve the descriptor, but change the executable.
		path, err := os.Readlink(filepath.Join(filepath.Dir(holder.fd), "..", "exe"))
		if err != nil || strings.TrimSuffix(path, " (deleted)") != holder.exe {
			return false
		}
	}
	return true
}

type uidProcessPaths struct {
	entries map[uint32]socketPaths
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

func (*linuxSearcher) RecheckSocketOwner() bool { return !C.IsAndroid }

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
	inode, uid, err := s.resolveSocketByNetlink(network, source, destination)
	if err != nil {
		return nil, err
	}
	processInfo := &adapter.ConnectionOwner{
		UserId: int32(uid),
	}
	if level >= FindLevelPath {
		processPaths, err := s.findProcessPaths(inode, uid)
		if err != nil {
			s.logger.DebugContext(ctx, "find process path: ", err)
		} else if C.IsAndroid {
			processInfo.ProcessPaths = common.Filter(processPaths, func(processPath string) bool {
				return !strings.HasPrefix(processPath, "/system/bin/app_process")
			})
		} else {
			processInfo.ProcessPaths = processPaths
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
func (s *linuxSearcher) findProcessPaths(targetInode, uid uint32) ([]string, error) {
	scanUIDs := []uint32{uid}
	if !C.IsAndroid {
		scanUIDs = append(scanUIDs, processPathsAllUsers)
	}
	for _, scanUID := range scanUIDs {
		paths, err := s.pathsForUID(scanUID, targetInode)
		if err != nil || len(paths) > 0 {
			return paths, err
		}
	}
	return nil, E.New("process of uid(", uid, "), inode(", targetInode, ") not found")
}

func (s *linuxSearcher) pathsForUID(uid, inode uint32) ([]string, error) {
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
	entries, err := buildProcessPaths(uid)
	if err != nil {
		return nil, err
	}
	s.processPathCache.Add(uid, &uidProcessPaths{entries: entries})
	// Cache only an observed miss, not every inode absent from a snapshot.
	// Another socket reusing the same addresses has its own inode.
	if !C.IsAndroid && len(entries[inode].paths) == 0 {
		s.missingPaths.Add([2]uint32{uid, inode}, struct{}{})
	}
	return entries[inode].paths, nil
}

func (s *linuxSearcher) cachedPaths(uid, inode uint32) ([]string, bool) {
	if cached, ok := s.processPathCache.Get(uid); ok {
		if row, found := cached.entries[inode]; found {
			return row.paths, row.stillHeld(inode)
		}
	}
	if !C.IsAndroid {
		_, missed := s.missingPaths.Get([2]uint32{uid, inode})
		return nil, missed
	}
	return nil, false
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
		info, err := file.Info()
		if err != nil {
			if isIgnorableProcError(err) {
				continue
			}
			return nil, err
		}
		if uid != processPathsAllUsers && info.Sys().(*syscall.Stat_t).Uid != uid {
			continue
		}
		processPath := filepath.Join(pathProc, file.Name())
		fdPath := filepath.Join(processPath, "fd")
		exePath, err := os.Readlink(filepath.Join(processPath, "exe"))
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
				row.holders = append(row.holders, socketHolder{fd: filename, exe: exePath})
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

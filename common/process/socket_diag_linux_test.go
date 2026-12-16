//go:build linux

package process

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func socketInode(t *testing.T, conn syscall.Conn) uint32 {
	rawConn, err := conn.SyscallConn()
	require.NoError(t, err)
	var inode uint32
	err = rawConn.Control(func(fd uintptr) {
		var stat syscall.Stat_t
		require.NoError(t, syscall.Fstat(int(fd), &stat))
		inode = uint32(stat.Ino)
	})
	require.NoError(t, err)
	return inode
}

func TestDumpSocketDiagTCP(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	first, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}).Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer first.Close()
	second, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 3), Port: int(M.AddrPortFromNet(first.LocalAddr()).Port())}}).Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer second.Close()
	destination := M.AddrPortFromNet(listener.Addr())
	for _, conn := range []net.Conn{second, first} {
		inode, uid, err := dumpSocketDiag(syscall.AF_INET, syscall.IPPROTO_TCP, M.AddrPortFromNet(conn.LocalAddr()), destination)
		require.NoError(t, err)
		require.Equal(t, socketInode(t, conn.(syscall.Conn)), inode)
		require.Equal(t, uint32(os.Getuid()), uid)
		inode, _, err = dumpSocketDiag(syscall.AF_INET, syscall.IPPROTO_TCP, M.AddrPortFromNet(conn.LocalAddr()), netip.AddrPort{})
		require.NoError(t, err)
		require.Equal(t, socketInode(t, conn.(syscall.Conn)), inode)
	}
	_, _, err = dumpSocketDiag(syscall.AF_INET, syscall.IPPROTO_TCP, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 4}), M.AddrPortFromNet(first.LocalAddr()).Port()), destination)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestDumpSocketDiagUDP(t *testing.T) {
	t.Parallel()
	first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	require.NoError(t, err)
	defer first.Close()
	port := M.AddrPortFromNet(first.LocalAddr()).Port()
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: int(port)})
	require.NoError(t, err)
	defer second.Close()
	for _, conn := range []*net.UDPConn{second, first} {
		inode, _, err := dumpSocketDiag(syscall.AF_INET, syscall.IPPROTO_UDP, M.AddrPortFromNet(conn.LocalAddr()), netip.AddrPort{})
		require.NoError(t, err)
		require.Equal(t, socketInode(t, conn), inode)
	}
	_, _, err = dumpSocketDiag(syscall.AF_INET, syscall.IPPROTO_UDP, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 4}), port), netip.AddrPort{})
	require.ErrorIs(t, err, ErrNotFound)

	wildcard, err := net.ListenUDP("udp4", &net.UDPAddr{})
	require.NoError(t, err)
	defer wildcard.Close()
	inode, _, err := dumpSocketDiag(syscall.AF_INET, syscall.IPPROTO_UDP, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 4}), M.AddrPortFromNet(wildcard.LocalAddr()).Port()), netip.AddrPort{})
	require.NoError(t, err)
	require.Equal(t, socketInode(t, wildcard), inode)
}

func TestLinuxSearcherFindProcessInfo(t *testing.T) {
	t.Parallel()
	searcher, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("test")})
	require.NoError(t, err)
	defer searcher.Close()
	executable, err := os.Executable()
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	tcpConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer tcpConn.Close()
	info, err := searcher.FindProcessInfo(context.Background(), N.NetworkTCP, M.AddrPortFromNet(tcpConn.LocalAddr()), M.AddrPortFromNet(listener.Addr()), FindLevelPath)
	require.NoError(t, err)
	require.Equal(t, []string{executable}, info.ProcessPaths)
	require.Equal(t, int32(os.Getuid()), info.UserId)
	info, err = searcher.FindProcessInfo(context.Background(), N.NetworkTCP, M.AddrPortFromNet(tcpConn.LocalAddr()), M.AddrPortFromNet(listener.Addr()), FindLevelOwner)
	require.NoError(t, err)
	require.Empty(t, info.ProcessPaths)
	require.Equal(t, int32(os.Getuid()), info.UserId)

	if !C.IsAndroid {
		lookup := func() *adapter.ConnectionOwner {
			info, err := searcher.FindProcessInfo(ContextWithFreshSocketPaths(context.Background()), N.NetworkTCP,
				M.AddrPortFromNet(tcpConn.LocalAddr()), M.AddrPortFromNet(listener.Addr()), FindLevelPath)
			require.NoError(t, err)
			require.Equal(t, int32(os.Getuid()), info.UserId)
			return info
		}
		require.Equal(t, []string{executable}, lookup().ProcessPaths)
		stopChild := holdSocketInChild(t, tcpConn.(*net.TCPConn))
		// A later scan sees both holders. Until then the warm snapshot may
		// keep naming the original one, whose descriptor is still open.
		searcher.ResetCache()
		require.Empty(t, lookup().ProcessPaths)
		stopChild()
		require.Equal(t, []string{executable}, lookup().ProcessPaths)
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	require.NoError(t, err)
	defer udpConn.Close()
	source := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), M.AddrPortFromNet(udpConn.LocalAddr()).Port())
	destination := netip.MustParseAddrPort("127.0.0.1:53")
	info, err = searcher.FindProcessInfo(context.Background(), N.NetworkUDP, source, destination, FindLevelPath)
	require.NoError(t, err)
	require.Equal(t, []string{executable}, info.ProcessPaths)
	if !C.IsAndroid {
		// Losing the last known descriptor must invalidate a warm path entry.
		require.NotNil(t, info.SocketOwnerValid)
		require.True(t, info.SocketOwnerValid())
		inode := socketInode(t, udpConn)
		alias, err := udpConn.File()
		require.NoError(t, err)
		t.Cleanup(func() { alias.Close() })
		require.NoError(t, udpConn.Close())
		require.True(t, info.SocketOwnerValid(), "dup must retain the original socket owner")
		require.NoError(t, alias.Close())
		require.False(t, info.SocketOwnerValid())
		paths, err := searcher.(*linuxSearcher).findProcessPaths(inode, uint32(os.Getuid()))
		require.Error(t, err)
		require.Empty(t, paths.paths)

		// The sender can close before the first packet reaches the TUN.
		unknown, err := searcher.FindProcessInfo(context.Background(), N.NetworkUDP, source, destination, FindLevelPath)
		require.NoError(t, err)
		require.Equal(t, int32(-1), unknown.UserId)
		require.Empty(t, unknown.ProcessPaths)
		require.True(t, unknown.SocketOwnerValid())
		time.Sleep(udpBindRefresh)
		rebound, err := net.ListenUDP("udp4", udpConn.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
		defer rebound.Close()
		require.False(t, unknown.SocketOwnerValid())
		require.False(t, unknown.RelayOwnerValid(), "an empty SOCKS source must observe its next bind")
	}
}

func TestLinuxSearcherUDPSnapshotReuse(t *testing.T) {
	if C.IsAndroid {
		t.Skip("requires native Linux process lookup")
	}
	created, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("test")})
	require.NoError(t, err)
	searcher := created.(*linuxSearcher)
	t.Cleanup(func() { searcher.Close() })
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	executable, err := os.Executable()
	require.NoError(t, err)
	lookup := func(destination string) *adapter.ConnectionOwner {
		info, err := searcher.FindProcessInfo(context.Background(), N.NetworkUDP, M.AddrPortFromNet(conn.LocalAddr()), netip.MustParseAddrPort(destination), FindLevelPath)
		require.NoError(t, err)
		return info
	}
	// Keep the snapshot past its lifetime so that only a scan can replace it.
	searcher.processPathCache.SetLifetime(time.Minute)
	active := lookup("192.0.2.1:53")
	require.Equal(t, []string{executable}, active.ProcessPaths)
	scanned, _ := searcher.processPathCache.Peek(processPathsAllUsers)
	requireNoScan := func() {
		t.Helper()
		latest, _ := searcher.processPathCache.Peek(processPathsAllUsers)
		require.Equal(t, scanned.started, latest.started)
	}
	require.Equal(t, []string{executable}, lookup("192.0.2.2:53").ProcessPaths)
	requireNoScan()
	time.Sleep(300 * time.Millisecond)
	require.True(t, active.SocketOwnerValid())
	requireNoScan()

	// The sole holder passes the socket on. The same inode, still listed in
	// the snapshot, must not keep naming it.
	stopChild := holdSocketInChild(t, conn)
	require.NoError(t, conn.Close())
	require.False(t, active.SocketOwnerValid())
	child, err := filepath.EvalSymlinks("/bin/cat")
	require.NoError(t, err)
	require.Equal(t, []string{child}, lookup("192.0.2.1:53").ProcessPaths)
	stopChild()

	// A socket in transit has no holder, so there is no descriptor to watch.
	// The verdict must yield once any later scan finds its receiver.
	conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	alias, err := conn.File()
	require.NoError(t, err)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(pair[0]); unix.Close(pair[1]) })
	require.NoError(t, unix.Sendmsg(pair[0], []byte{0}, unix.UnixRights(int(alias.Fd())), nil, 0))
	require.NoError(t, alias.Close())
	require.NoError(t, conn.Close())
	transit := lookup("192.0.2.1:53")
	require.Empty(t, transit.ProcessPaths)
	require.True(t, transit.SocketOwnerValid())
	rights := make([]byte, unix.CmsgSpace(4))
	_, n, _, _, err := unix.Recvmsg(pair[1], make([]byte, 1), rights, unix.MSG_CMSG_CLOEXEC)
	require.NoError(t, err)
	messages, err := unix.ParseSocketControlMessage(rights[:n])
	require.NoError(t, err)
	fds, err := unix.ParseUnixRights(&messages[0])
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(fds[0]) })
	require.Equal(t, []string{executable}, lookup("192.0.2.2:53").ProcessPaths)
	require.False(t, transit.SocketOwnerValid())
}

func TestLinuxSearcherUDPOverlap(t *testing.T) {
	if C.IsAndroid {
		t.Skip("requires native Linux process lookup")
	}
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			loopback, wildcard := "127.0.0.1:0", "0.0.0.0:0"
			if network == "udp6" {
				loopback, wildcard = "[::1]:0", "[::]:0"
			}
			listener, err := net.ListenPacket(network, loopback)
			require.NoError(t, err)
			t.Cleanup(func() { listener.Close() })

			dialer := net.Dialer{Control: udpReusePort}
			first, err := dialer.DialContext(ctx, network, listener.LocalAddr().String())
			require.NoError(t, err)
			t.Cleanup(func() { first.Close() })
			source := M.AddrPortFromNet(first.LocalAddr())
			destination := M.AddrPortFromNet(listener.LocalAddr())
			searcher, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("test")})
			require.NoError(t, err)
			t.Cleanup(func() { searcher.Close() })
			before, err := searcher.FindProcessInfo(ctx, N.NetworkUDP, source, destination, FindLevelPath)
			require.NoError(t, err)
			require.True(t, before.SocketOwnerValid())
			// Keep a second verdict until the temporary overlapping sockets
			// below have closed again.
			periodic, err := searcher.FindProcessInfo(ctx, N.NetworkUDP, source, destination, FindLevelPath)
			require.NoError(t, err)
			require.True(t, periodic.SocketOwnerValid())
			listenConfig := net.ListenConfig{Control: udpReusePort}
			second, err := listenConfig.ListenPacket(ctx, network, netip.AddrPortFrom(netip.MustParseAddrPort(wildcard).Addr(), source.Port()).String())
			require.NoError(t, err)
			t.Cleanup(func() { second.Close() })
			time.Sleep(udpBindRefresh)
			require.False(t, before.SocketOwnerValid(), "a new bind invalidates the original tuple even while its socket stays open")
			require.False(t, before.RelayOwnerValid(), "a SOCKS target must reject the same overlapping bind")

			executable, err := os.Executable()
			require.NoError(t, err)
			otherListener, err := net.ListenPacket(network, loopback)
			require.NoError(t, err)
			t.Cleanup(func() { otherListener.Close() })
			dialer.LocalAddr = first.LocalAddr()
			otherPeer, err := dialer.DialContext(ctx, network, otherListener.LocalAddr().String())
			require.NoError(t, err)
			t.Cleanup(func() { otherPeer.Close() })
			candidates, err := searcher.(*linuxSearcher).udpSocketCandidates(source)
			require.NoError(t, err)
			require.Len(t, candidates, 3, "sendto can override a connected peer")

			lookup := func() *adapter.ConnectionOwner {
				info, err := searcher.FindProcessInfo(ctx, N.NetworkUDP, source, destination, FindLevelPath)
				require.NoError(t, err)
				return info
			}
			original := lookup()
			require.Equal(t, []string{executable}, original.ProcessPaths)
			stopChild := holdSocketInChild(t, second.(*net.UDPConn))
			// The original descriptors remain open, including the one shared
			// with another executable. A scan for any other lookup reveals it,
			// and the next lookup cannot return to the earlier snapshot.
			_, err = searcher.(*linuxSearcher).scanProcessPaths(uint32(os.Getuid()))
			require.NoError(t, err)
			require.False(t, original.SocketOwnerValid())
			ambiguous := lookup()
			require.Empty(t, ambiguous.ProcessPaths)
			require.True(t, ambiguous.SocketOwnerValid())
			require.NoError(t, second.Close())
			// Distinct inodes still overlap after only the parent's copy closes.
			require.Empty(t, lookup().ProcessPaths)
			stopChild()
			require.False(t, ambiguous.SocketOwnerValid())
			released := lookup()
			require.Equal(t, []string{executable}, released.ProcessPaths)

			require.NoError(t, otherPeer.Close())
			released = lookup()
			require.Equal(t, []string{executable}, lookup().ProcessPaths)
			require.True(t, released.SocketOwnerValid(), "a new lookup confirmed the original owner")
			// A single socket can itself be ambiguous while both holders live.
			stopChild = holdSocketInChild(t, first.(*net.UDPConn))
			// A regular TCP lookup scans this UID without replacing the
			// all-users snapshot used by UDP.
			inode := socketInode(t, first.(*net.UDPConn))
			snapshot, err := searcher.(*linuxSearcher).scanProcessPaths(uint32(os.Getuid()))
			require.NoError(t, err)
			require.Len(t, snapshot.entries[inode].paths, 2)
			require.False(t, periodic.SocketOwnerValid(), "a reusable global scan predates the UID conflict")
			require.False(t, released.SocketOwnerValid(), "the UID scan already observed two owners")
			require.Empty(t, lookup().ProcessPaths, "new DNS admission cannot reuse an earlier single-holder verdict")
			require.False(t, released.SocketOwnerValid(), "a new lookup already observed the shared socket")
			ambiguous = lookup()
			require.Empty(t, ambiguous.ProcessPaths)
			stopChild()
			require.False(t, ambiguous.SocketOwnerValid())
			require.Equal(t, []string{executable}, lookup().ProcessPaths)
		})
	}
}

func TestLinuxSearcherUDPDualStackWildcard(t *testing.T) {
	if C.IsAndroid {
		t.Skip("requires native Linux process lookup")
	}
	t.Parallel()
	ctx := context.Background()
	config := net.ListenConfig{Control: udpReusePort}
	v4, err := config.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer v4.Close()
	source := M.AddrPortFromNet(v4.LocalAddr())
	searcher, err := NewSearcher(Config{Logger: log.NewNOPFactory().NewLogger("test")})
	require.NoError(t, err)
	defer searcher.Close()
	for _, ipv6Only := range []int{0, 1} {
		config.Control = func(network, address string, raw syscall.RawConn) error {
			if err := udpReusePort(network, address, raw); err != nil {
				return err
			}
			var socketErr error
			if err := raw.Control(func(fd uintptr) {
				socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, ipv6Only)
			}); err != nil {
				return err
			}
			return socketErr
		}
		v6, err := config.ListenPacket(ctx, "udp6", netip.AddrPortFrom(netip.IPv6Unspecified(), source.Port()).String())
		require.NoError(t, err)
		candidates, err := searcher.(*linuxSearcher).udpSocketCandidates(source)
		require.NoError(t, v6.Close())
		require.NoError(t, err)
		require.Len(t, candidates, 2-ipv6Only)
	}
}

func udpReusePort(_, _ string, raw syscall.RawConn) error {
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return socketErr
}

func holdSocketInChild(t *testing.T, conn interface{ File() (*os.File, error) }) func() {
	t.Helper()
	alias, err := conn.File()
	require.NoError(t, err)
	defer alias.Close()
	child := exec.Command("/bin/cat")
	child.ExtraFiles = []*os.File{alias}
	stdin, err := child.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, child.Start())
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			require.NoError(t, stdin.Close())
			require.NoError(t, child.Wait())
		}
	}
	t.Cleanup(stop)
	return stop
}

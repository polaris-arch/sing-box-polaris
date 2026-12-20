//go:build darwin && !ios

package process

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDarwinClientProcess(t *testing.T) {
	const addressKey = "SING_BOX_TEST_PROCESS_ADDRESS"
	if addr := os.Getenv(addressKey); addr != "" {
		conn, err := net.Dial("udp", addr)
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = conn.Write([]byte{1})
		require.NoError(t, err)
		_, err = conn.Read(make([]byte, 1))
		require.NoError(t, err)
		return
	}
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer server.Close()
	require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDarwinClientProcess$")
	cmd.Env = append(os.Environ(), addressKey+"="+server.LocalAddr().String())
	require.NoError(t, cmd.Start())
	_, client, err := server.ReadFromUDPAddrPort(make([]byte, 1))
	require.NoError(t, err)
	dst := server.LocalAddr().(*net.UDPAddr).AddrPort()
	entries := appendDarwinUserSockets(nil, "udp", uint32(os.Getpid()))
	native, _, nativeErr := matchDarwinConnectionEntry(entries, "udp", client, dst)
	owner, lookupErr := FindDarwinConnectionOwner("udp", client, dst)
	var relayOwnerValid func() bool
	if os.Geteuid() != 0 {
		// The previous owner can still be alive and match the entire cached tuple.
		searcher := &darwinSearcher{}
		require.True(t, searcher.RecheckSocketOwner(true))
		require.False(t, searcher.RecheckSocketOwner(false))
		stale := native
		stale.pid = uint32(os.Getpid())
		finder := newDarwinConnectionFinder(time.Hour)
		finder.snapshots["udp"] = darwinSnapshot{createdAt: time.Now(), entries: []darwinConnectionEntry{stale}}
		current, err := finder.find("udp", client, dst, searcher.RecheckSocketOwner(true))
		require.NoError(t, err)
		require.Equal(t, uint32(cmd.Process.Pid), current.ProcessID)
		require.NotEmpty(t, current.ProcessPaths)
		relayOwnerValid = current.RelayOwnerValid
		require.NotNil(t, relayOwnerValid)
		require.True(t, relayOwnerValid())
	}
	_, err = server.WriteToUDPAddrPort([]byte{1}, client)
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	if relayOwnerValid != nil {
		require.False(t, relayOwnerValid())
	}
	require.NoError(t, nativeErr)
	require.Equal(t, uint32(cmd.Process.Pid), native.pid)
	require.NoError(t, lookupErr)
	require.Equal(t, uint32(cmd.Process.Pid), owner.ProcessID)
	require.NotEmpty(t, owner.ProcessPaths)
}

func TestDarwinUDPOwner(t *testing.T) {
	src := netip.MustParseAddrPort("[::1]:12345")
	dst := netip.MustParseAddrPort("[::1]:54321")
	entry := darwinConnectionEntry{pid: 1, localAddr: src.Addr(), localPort: src.Port(), remoteAddr: dst.Addr(), remotePort: dst.Port()}
	_, _, err := matchDarwinConnectionEntry([]darwinConnectionEntry{entry}, "udp", src, netip.AddrPortFrom(dst.Addr(), 53))
	require.ErrorIs(t, err, ErrNotFound)
	other := entry
	other.pid++
	_, _, err = matchDarwinConnectionEntry([]darwinConnectionEntry{entry, other}, "udp", src, dst)
	require.ErrorIs(t, err, ErrNotFound)
	other.localAddr, other.remotePort = netip.IPv6Unspecified(), 0
	_, _, err = matchDarwinConnectionEntry([]darwinConnectionEntry{other, entry}, "udp", src, dst)
	require.ErrorIs(t, err, ErrNotFound)
	entry.remotePort = 0
	_, _, err = matchDarwinConnectionEntry([]darwinConnectionEntry{entry, other}, "udp", src, dst)
	require.ErrorIs(t, err, ErrNotFound)
}

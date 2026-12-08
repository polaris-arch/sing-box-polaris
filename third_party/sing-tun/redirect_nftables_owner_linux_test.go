//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/mdlayher/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"golang.org/x/sys/unix"
)

type ownerTestFinder struct {
	control.InterfaceFinder
	update     func() error
	interfaces []control.Interface
}

func (f ownerTestFinder) Update() error {
	if f.update != nil {
		return f.update()
	}
	return nil
}
func (f ownerTestFinder) Interfaces() []control.Interface { return f.interfaces }

func TestNFTOwnerEarlySetupFailureClosesAndLatches(t *testing.T) {
	for _, failure := range []error{syscall.EOPNOTSUPP, syscall.EPERM} {
		t.Run(failure.Error(), func(t *testing.T) {
			sent := false
			nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
				sent = true
				for _, msg := range messages {
					if uint16(msg.Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWTABLE {
						if msg.Header.Flags&netlink.Excl == 0 {
							t.Error("creation not exclusive")
						}
						attrs, decodeErr := netlink.UnmarshalAttributes(msg.Data[4:])
						if decodeErr != nil {
							t.Fatal(decodeErr)
						}
						owner := false
						for _, attr := range attrs {
							if attr.Type == unix.NFTA_TABLE_FLAGS {
								owner = binaryutil.BigEndian.Uint32(attr.Data) == nftTableFlagOwner
							}
						}
						if !owner {
							t.Error("missing non-persistent OWNER flag")
						}
					}
				}
				return nil, failure
			}))
			if err != nil {
				t.Fatal(err)
			}
			r := &autoRedirect{tableName: "test", enableIPv4: true, customRedirectPort: 1234, tunOptions: &Options{}, interfaceFinder: ownerTestFinder{interfaces: []control.Interface{{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}}}
			err = r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { return nft, nil })
			if !errors.Is(err, failure) || !sent || r.nftConn != nil || !r.nftClosed {
				t.Fatalf("failure not retained/closed: sent=%v err=%v closed=%v", sent, err, r.nftClosed)
			}
			// The first set Flush occurs before final commit; it must not leak an owner.
			if r.firewallSetupAttempted.Load() {
				t.Fatal("final commit unexpectedly reached")
			}
			if err = r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { t.Fatal("reopened closed owner"); return nil, nil }); err == nil {
				t.Fatal("closed setup accepted")
			}
		})
	}
}

func TestNFTOwnerPreFlushFailureCloses(t *testing.T) {
	failure := errors.New("finder failed")
	nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func([]netlink.Message) ([]netlink.Message, error) { t.Error("unexpected send"); return nil, nil }))
	if err != nil {
		t.Fatal(err)
	}
	r := &autoRedirect{tunOptions: &Options{}, interfaceFinder: ownerTestFinder{update: func() error { return failure }}}
	if err = r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { return nft, nil }); !errors.Is(err, failure) || r.nftConn != nil || !r.nftClosed {
		t.Fatalf("err=%v closed=%v", err, r.nftClosed)
	}
}

func TestNFTOwnerCleanupWaitsForUpdateAndRejectsLateCallback(t *testing.T) {
	nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func([]netlink.Message) ([]netlink.Message, error) {
		t.Error("unexpected transient/send")
		return nil, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	r := &autoRedirect{nftConn: nft, tunOptions: &Options{NetNs: "synthetic"}, interfaceFinder: ownerTestFinder{update: func() error { close(entered); <-release; return nil }}}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := r.updateNetworkAddresses(); err != nil {
			t.Error(err)
		}
	}()
	<-entered
	go func() {
		defer wg.Done()
		if err := r.cleanupNFTables(); err != nil {
			t.Error(err)
		}
	}()
	close(release)
	wg.Wait()
	if r.nftConn != nil || !r.nftClosed {
		t.Fatal("owner not detached")
	}
	r.interfaceFinder = nil
	if err := r.updateNetworkAddresses(); err != nil {
		t.Fatal(err)
	}
	if err := r.cleanupNFTables(); err != nil {
		t.Fatal(err)
	}
}

func TestNFTOwnerCloseReleasesSocketWhenNamespaceIsGone(t *testing.T) {
	nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func([]netlink.Message) ([]netlink.Message, error) { t.Error("unexpected send"); return nil, nil }))
	if err != nil {
		t.Fatal(err)
	}
	r := &autoRedirect{useNFTables: true, nftConn: nft, tunOptions: &Options{NetNs: t.TempDir() + "/missing"}}
	r.firewallSetupAttempted.Store(true)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Close(); err == nil {
				t.Error("missing namespace error lost")
			}
		}()
	}
	wg.Wait()
	if r.nftConn != nil || !r.nftClosed {
		t.Fatal("owner socket retained")
	}
	if err := r.updateNetworkAddresses(); err != nil {
		t.Fatal(err)
	}
}

// This fixture uses the pinned dependency's test netlink transport, not a kernel
// ruleset. A live nlconn assertion also detects its silent transient fallback.
func TestNFTOwnerSuccessfulSetupUpdateAndFailedUpdate(t *testing.T) {
	for _, failUpdate := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "update-error"}[failUpdate], func(t *testing.T) {
			batches, queries, sends := 0, 0, 0
			failBatch := false
			nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
				sends++
				for _, msg := range messages {
					if uint16(msg.Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_DELTABLE {
						t.Error("name-based delete emitted")
					}
				}
				if len(messages) == 1 && uint16(messages[0].Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETTABLE {
					attrs, e := netlink.UnmarshalAttributes(messages[0].Data[4:])
					if e != nil {
						return nil, e
					}
					name := ""
					for _, a := range attrs {
						if a.Type == unix.NFTA_TABLE_NAME {
							name = strings.TrimRight(string(a.Data), "\x00")
						}
					}
					if name == "fw4" {
						return nil, syscall.ENOENT
					}
					queries++
					data, e := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_TABLE_NAME, Data: []byte(name + "\x00")}, {Type: unix.NFTA_TABLE_FLAGS, Data: binaryutil.BigEndian.PutUint32(nftTableFlagOwner)}})
					if e != nil {
						return nil, e
					}
					return []netlink.Message{{Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE), Sequence: messages[0].Header.Sequence, PID: messages[0].Header.PID}, Data: append([]byte{byte(nftables.TableFamilyINet), 0, 0, 0}, data...)}}, nil
				}
				batches++
				if failBatch {
					return nil, syscall.EPERM
				}
				return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			socket := func() uintptr { return reflect.ValueOf(nft).Elem().FieldByName("nlconn").Pointer() }
			originalSocket := socket()
			if originalSocket == 0 {
				t.Fatal("no lasting socket")
			}
			finder := &ownerTestFinder{interfaces: []control.Interface{{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}}
			r := &autoRedirect{tableName: "test-owner", customRedirectPort: 1234, enableIPv4: true, tunOptions: &Options{Name: "tun-test", NetNs: "synthetic"}, interfaceFinder: finder, logger: logger.NOP()}
			if err := r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { return nft, nil }); err != nil {
				t.Fatal(err)
			}
			if batches < 2 || r.nftConn != nft || socket() != originalSocket {
				t.Fatalf("setup lost owner: batches=%d", batches)
			}
			before := batches
			finder.interfaces = []control.Interface{{Addresses: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}}}
			failBatch = failUpdate
			err = r.updateNetworkAddresses()
			if failUpdate {
				if !errors.Is(err, syscall.EPERM) || r.nftConn != nil || !r.nftClosed || socket() != 0 {
					t.Fatalf("failed update kept owner: %v", err)
				}
			} else {
				if err != nil || batches <= before || queries != 1 || socket() != originalSocket {
					t.Fatalf("update did not reuse owner: batches=%d queries=%d err=%v", batches, queries, err)
				}
				if err = r.cleanupNFTables(); err != nil {
					t.Fatal(err)
				}
				if socket() != 0 {
					t.Fatal("cleanup did not close lasting socket")
				}
			}
			count := sends
			finder.update = func() error { t.Error("late callback reached finder"); return nil }
			if err = r.updateNetworkAddresses(); err != nil {
				t.Fatal(err)
			}
			if sends != count {
				t.Fatal("closed owner sent again")
			}
		})
	}
}

func TestNFTOwnerReplacesTableInOneBatch(t *testing.T) {
	newTable := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWTABLE)
	delTable := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELTABLE)
	var batches [][]uint16
	failBatch := false
	nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
		if len(messages) == 1 && uint16(messages[0].Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETTABLE {
			return nil, syscall.ENOENT // no fw4
		}
		if len(messages) == 0 {
			return nil, nil
		}
		var types []uint16
		for _, msg := range messages {
			types = append(types, uint16(msg.Header.Type))
		}
		batches = append(batches, types)
		if failBatch {
			return nil, syscall.EPERM
		}
		return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	finder := &ownerTestFinder{interfaces: []control.Interface{{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}}
	r := &autoRedirect{tableName: "test-owner", customRedirectPort: 1234, enableIPv4: true, tunOptions: &Options{Name: "tun-test", NetNs: "synthetic"}, interfaceFinder: finder, logger: logger.NOP()}
	if err = r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { return nft, nil }); err != nil {
		t.Fatal(err)
	}
	created := batches[len(batches)-1]
	finder.update = func() error { t.Error("replacement queried interfaces"); return nil }
	for _, fail := range []bool{false, true} {
		batches, failBatch = nil, fail
		r.tunOptions.ExcludeMACAddress = []net.HardwareAddr{{2, 0, 0, 0, 0, 0x0a}}
		err = r.nftablesReplaceTable(routeAddresses{})
		if fail != (err != nil) || r.nftConn != nft || r.nftClosed {
			t.Fatalf("fail=%v: replacement lost the owner: %v", fail, err)
		}
		// One transaction deletes the table and creates the replacement.
		if len(batches) != 1 || slices.Index(batches[0], delTable) < 0 || slices.Index(batches[0], newTable) < slices.Index(batches[0], delTable) || len(batches[0]) <= len(created) {
			t.Fatalf("fail=%v: replacement batches %v", fail, batches)
		}
	}
}

func TestNFTJoinedFlowSets(t *testing.T) {
	newSet := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSET)
	newSetElement := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSETELEM)
	setName := func(msg netlink.Message, nameType uint16) string {
		attrs, err := netlink.UnmarshalAttributes(msg.Data[4:])
		if err != nil {
			t.Fatal(err)
		}
		for _, attr := range attrs {
			if attr.Type == nameType {
				return strings.TrimRight(string(attr.Data), "\x00")
			}
		}
		return ""
	}
	for _, enableIPv6 := range []bool{false, true} {
		var created, written []string
		nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
			if len(messages) == 1 && uint16(messages[0].Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETTABLE {
				return nil, syscall.ENOENT // no fw4
			}
			for _, msg := range messages {
				switch uint16(msg.Header.Type) {
				case newSet:
					if name := setName(msg, unix.NFTA_SET_NAME); strings.Contains(name, "joined") || strings.Contains(name, "left") {
						created = append(created, name)
					}
				case newSetElement:
					written = append(written, setName(msg, unix.NFTA_SET_ELEM_LIST_SET))
				}
			}
			return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}}, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		finder := &ownerTestFinder{interfaces: []control.Interface{{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}}
		r := &autoRedirect{tableName: "test-joined", customRedirectPort: 1234, enableIPv4: true, enableIPv6: enableIPv6, tunOptions: &Options{Name: "tun-test", NetNs: "synthetic"}, interfaceFinder: finder, logger: logger.NOP()}
		if err = r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { return nft, nil }); err != nil {
			t.Fatal(err)
		}
		written = nil
		joined, left := []net.IP{net.IPv4(10, 10, 0, 10).To4(), net.ParseIP("fe80::a")}, []net.IP{net.IPv4(10, 10, 0, 11).To4(), net.ParseIP("fe80::b")}
		if err = r.nftablesAddReclassified(joined, left, [][]byte{make([]byte, 16)}, [][]byte{make([]byte, 40)}); err != nil {
			t.Fatal(err)
		}
		want := "[inet4_joined_address_set inet4_joined_flow_set inet4_left_address_set]"
		if enableIPv6 {
			want = "[inet4_joined_address_set inet4_joined_flow_set inet4_left_address_set inet6_joined_address_set inet6_joined_flow_set inet6_left_address_set]"
		}
		if got := fmt.Sprint(created); got != want {
			t.Errorf("ipv6=%v: created %s, want %s", enableIPv6, got, want)
		}
		if got := fmt.Sprint(written); got != want {
			t.Errorf("ipv6=%v: wrote %s, want %s", enableIPv6, got, want)
		}
	}
}

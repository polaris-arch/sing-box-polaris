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
	sagernetlink "github.com/sagernet/netlink"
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

// The reclassified sets follow the latest classification of each neighbor
// and keep it across table replacements until the owner closes, while the
// current options bear it out and no other MAC, nor the neighbor on another
// link, holds its address.
func TestNFTReclassifiedSetsFollowLatestClassification(t *testing.T) {
	newSet := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSET)
	newSetElement := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSETELEM)
	delSetElement := uint16(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_DELSETELEM)
	// attributes returns the values of the attributes of type in data, all of
	// them for type 0: the elements of a list are numbered.
	attributes := func(data []byte, attrType uint16) [][]byte {
		attrs, err := netlink.UnmarshalAttributes(data)
		if err != nil {
			t.Fatal(err)
		}
		var values [][]byte
		for _, attr := range attrs {
			if attrType == 0 || attr.Type&^(unix.NLA_F_NESTED|unix.NLA_F_NET_BYTEORDER) == attrType {
				values = append(values, attr.Data)
			}
		}
		return values
	}
	setName := func(msg netlink.Message, nameType uint16) string {
		return strings.TrimRight(string(slices.Concat(attributes(msg.Data[4:], nameType)...)), "\x00")
	}
	var created []string
	written := make(map[string][]string) // set: hex keys
	var flushed int
	reclassifiedSet := func(name string) bool { return strings.Contains(name, "joined") || strings.Contains(name, "left") }
	nft, err := nftables.New(nftables.AsLasting(), nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
		if len(messages) == 1 && uint16(messages[0].Header.Type) == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_GETTABLE {
			return nil, syscall.ENOENT // no fw4
		}
		for _, msg := range messages {
			switch uint16(msg.Header.Type) {
			case newSet:
				if name := setName(msg, unix.NFTA_SET_NAME); reclassifiedSet(name) {
					created = append(created, name)
				}
			case newSetElement:
				name := setName(msg, unix.NFTA_SET_ELEM_LIST_SET)
				if !reclassifiedSet(name) {
					continue
				}
				for _, list := range attributes(msg.Data[4:], unix.NFTA_SET_ELEM_LIST_ELEMENTS) {
					for _, element := range attributes(list, 0) {
						for _, key := range attributes(element, unix.NFTA_SET_ELEM_KEY) {
							for _, value := range attributes(key, unix.NFTA_DATA_VALUE) {
								written[name] = append(written[name], fmt.Sprintf("%x", value))
							}
						}
					}
				}
			case delSetElement:
				flushed++
			}
		}
		return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	finder := &ownerTestFinder{interfaces: []control.Interface{{Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}}
	r := &autoRedirect{tableName: "test-reclassified", customRedirectPort: 1234, enableIPv4: true, enableIPv6: true, tunOptions: &Options{Name: "tun-test", NetNs: "synthetic"}, interfaceFinder: finder, logger: logger.NOP()}
	if err = r.setupNFTablesWithOwner(routeAddresses{}, func() (*nftables.Conn, error) { return nft, nil }); err != nil {
		t.Fatal(err)
	}
	want := "[inet4_joined_address_set inet4_joined_flow_set inet4_left_address_set inet6_joined_address_set inet6_joined_flow_set inet6_left_address_set]"
	if got := fmt.Sprint(created); got != want {
		t.Fatalf("created %s, want %s", got, want)
	}
	macD, macE, macF := net.HardwareAddr{2, 0, 0, 0, 0, 0x0d}, net.HardwareAddr{2, 0, 0, 0, 0, 0x0e}, net.HardwareAddr{2, 0, 0, 0, 0, 0x0f}
	links := map[int]string{3: "lan0", 4: "lan1"}
	d := sagernetlink.Neigh{LinkIndex: 3, IP: net.IPv4(10, 10, 0, 10).To4(), HardwareAddr: macD}
	e := sagernetlink.Neigh{LinkIndex: 3, IP: net.IPv4(10, 10, 0, 11).To4(), HardwareAddr: macE}
	f := sagernetlink.Neigh{LinkIndex: 3, IP: net.ParseIP("fe80::a"), HardwareAddr: macF}
	keyE := []byte{203, 0, 113, 10, 27, 90, 0, 0, 10, 10, 0, 11, 156, 65, 0, 0}
	flowE := &sagernetlink.ConntrackFlow{}
	flowE.Forward.Protocol, flowE.Forward.SrcIP, flowE.Forward.SrcPort = unix.IPPROTO_UDP, e.IP, 40001
	flowE.Forward.DstIP, flowE.Forward.DstPort = net.IPv4(203, 0, 113, 10).To4(), 7002
	expect := func(stage string, wantFlushed int, want map[string][]string) {
		t.Helper()
		for _, keys := range written {
			slices.Sort(keys)
		}
		if fmt.Sprint(written) != fmt.Sprint(want) || flushed != wantFlushed {
			t.Errorf("%s: wrote %v flushing %d sets, want %v flushing %d", stage, written, flushed, want, wantFlushed)
		}
		written, flushed = make(map[string][]string), 0
	}
	replace := func(stage string, want map[string][]string) {
		t.Helper()
		if err := r.nftablesReplaceTable(routeAddresses{}); err != nil {
			t.Fatal(err)
		}
		expect(stage, 0, want)
	}
	// reclassify applies options excluding the MACs, with the neighbor table
	// online, and writes the reclassified sets: all six or, with nothing to
	// change, none.
	reclassify := func(stage string, exclude []net.HardwareAddr, online, joined, left []sagernetlink.Neigh, want map[string][]string) {
		t.Helper()
		r.tunOptions.ExcludeMACAddress = exclude
		if err := r.nftablesReclassify(online, links, joined, left, []*sagernetlink.ConntrackFlow{flowE}, nil); err != nil {
			t.Fatal(err)
		}
		wantFlushed := 6
		if want == nil {
			wantFlushed, want = 0, map[string][]string{}
		}
		expect(stage, wantFlushed, want)
	}
	all := []sagernetlink.Neigh{d, e, f}
	replace("no reclassification", map[string][]string{})
	left := map[string][]string{"inet4_left_address_set": {"0a0a000a"}, "inet6_left_address_set": {"fe80000000000000000000000000000a"}}
	reclassify("d and f leave", []net.HardwareAddr{macD, macF}, all, nil, []sagernetlink.Neigh{d, f}, left)
	replace("replacement after d and f left", left)
	both := map[string][]string{
		"inet4_joined_address_set": {"0a0a000b"}, "inet4_joined_flow_set": {fmt.Sprintf("%x", keyE)},
		"inet4_left_address_set": {"0a0a000a"}, "inet6_left_address_set": {"fe80000000000000000000000000000a"},
	}
	reclassify("e joins", []net.HardwareAddr{macD, macF}, all, []sagernetlink.Neigh{e}, nil, both)
	replace("replacement after e joined", both)
	reclassify("d joins again", []net.HardwareAddr{macF}, all, []sagernetlink.Neigh{d}, nil, map[string][]string{
		"inet4_joined_address_set": {"0a0a000a", "0a0a000b"}, "inet4_joined_flow_set": {fmt.Sprintf("%x", keyE)},
		"inet6_left_address_set": {"fe80000000000000000000000000000a"},
	})
	// A neighbor leaves with its flow keys; one that is no client is only
	// forgotten.
	reclassify("e leaves, f joins without flows", []net.HardwareAddr{macE}, all, nil, []sagernetlink.Neigh{e}, map[string][]string{
		"inet4_joined_address_set": {"0a0a000a"}, "inet4_left_address_set": {"0a0a000b"},
	})
	fLeft := map[string][]string{
		"inet4_joined_address_set": {"0a0a000a"}, "inet4_left_address_set": {"0a0a000b"}, "inet6_left_address_set": {"fe80000000000000000000000000000a"},
	}
	reclassify("f leaves", []net.HardwareAddr{macE, macF}, all, nil, []sagernetlink.Neigh{f}, fLeft)
	// Rules replaced for new options write only the records they bear out,
	// before the reset forgets the others; the records stay meanwhile.
	r.tunOptions.ExcludeMACAddress = []net.HardwareAddr{macD, macE}
	replace("replacement before the reset", map[string][]string{"inet4_left_address_set": {"0a0a000b"}})
	r.tunOptions.ExcludeMACAddress = []net.HardwareAddr{macE, macF}
	replace("replacement with the records borne out again", fLeft)
	// Offline, d no longer redirected and e redirected again are forgotten,
	// though no neighbor reclassifies; f, offline as well, stays left.
	onlyF := map[string][]string{"inet6_left_address_set": {"fe80000000000000000000000000000a"}}
	reclassify("d and e offline and reclassified", []net.HardwareAddr{macD, macF}, nil, nil, nil, onlyF)
	reclassify("records still borne out", []net.HardwareAddr{macD, macF}, all, nil, nil, nil)
	replace("replacement keeps f", onlyF)
	// Another device holds the address of f: its record goes.
	g := f
	g.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 0x10}
	reclassify("address of f moves to g", []net.HardwareAddr{macD, macF}, []sagernetlink.Neigh{d, e, g}, nil, nil, map[string][]string{})
	replace("replacement after f moved", map[string][]string{})
	// The same device on another link: its record goes.
	reclassify("e leaves again", []net.HardwareAddr{macD, macE, macF}, []sagernetlink.Neigh{d, e, g}, nil, []sagernetlink.Neigh{e}, map[string][]string{"inet4_left_address_set": {"0a0a000b"}})
	moved := e
	moved.LinkIndex = 4
	reclassify("e moves to lan1", []net.HardwareAddr{macD, macE, macF}, []sagernetlink.Neigh{d, moved, g}, nil, nil, map[string][]string{})
	replace("replacement after e moved", map[string][]string{})
	_ = r.cleanupNFTables()
	if r.joinedAddresses != nil || r.leftAddresses != nil {
		t.Fatalf("closed owner kept joined %v and left %v", r.joinedAddresses, r.leftAddresses)
	}
}

// The forwarded flow hold only reads each packet's conntrack state: no
// verdict, mark or other statement may change how the host forwards.
func TestHoldConntrackOnlyReadsState(t *testing.T) {
	var sent []netlink.Message
	previous := openHoldNFTables
	openHoldNFTables = func() (*nftables.Conn, error) {
		return nftables.New(nftables.AsLasting(), nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
			sent = append(sent, messages...)
			return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}}, nil
		}))
	}
	t.Cleanup(func() { openHoldNFTables = previous })
	release, err := HoldConntrack("test")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var chains, rules int
	for _, msg := range sent {
		attrs, err := netlink.UnmarshalAttributes(msg.Data[4:])
		if err != nil {
			t.Fatal(err)
		}
		switch uint16(msg.Header.Type) {
		case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWCHAIN:
			chains++
			for _, attr := range attrs {
				switch attr.Type {
				case unix.NFTA_CHAIN_POLICY:
					t.Error("chain sets a policy")
				case unix.NFTA_CHAIN_TYPE:
					if string(attr.Data) != "filter\x00" {
						t.Errorf("chain type %q", attr.Data)
					}
				case unix.NLA_F_NESTED | unix.NFTA_CHAIN_HOOK:
					hook, err := netlink.UnmarshalAttributes(attr.Data)
					if err != nil {
						t.Fatal(err)
					}
					for _, hookAttr := range hook {
						if hookAttr.Type == unix.NFTA_HOOK_HOOKNUM && binaryutil.BigEndian.Uint32(hookAttr.Data) != unix.NF_INET_FORWARD {
							t.Errorf("chain hook %d", binaryutil.BigEndian.Uint32(hookAttr.Data))
						}
					}
				}
			}
		case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE:
			rules++
			var names []string
			for _, attr := range attrs {
				if attr.Type != unix.NLA_F_NESTED|unix.NFTA_RULE_EXPRESSIONS {
					continue
				}
				elements, err := netlink.UnmarshalAttributes(attr.Data)
				if err != nil {
					t.Fatal(err)
				}
				for _, element := range elements {
					fields, err := netlink.UnmarshalAttributes(element.Data)
					if err != nil {
						t.Fatal(err)
					}
					var name string
					for _, field := range fields {
						switch field.Type {
						case unix.NFTA_EXPR_NAME:
							name = strings.TrimRight(string(field.Data), "\x00")
							names = append(names, name)
						case unix.NLA_F_NESTED | unix.NFTA_EXPR_DATA:
							if name != "ct" {
								continue
							}
							data, err := netlink.UnmarshalAttributes(field.Data)
							if err != nil {
								t.Fatal(err)
							}
							for _, item := range data {
								if item.Type == unix.NFTA_CT_KEY && binaryutil.BigEndian.Uint32(item.Data) != unix.NFT_CT_STATE {
									t.Errorf("ct key %d", binaryutil.BigEndian.Uint32(item.Data))
								}
							}
						}
					}
				}
			}
			if !slices.Equal(names, []string{"ct", "counter"}) {
				t.Errorf("rule expressions %v", names)
			}
		}
	}
	if chains != 1 || rules != 1 {
		t.Fatalf("%d chains, %d rules", chains, rules)
	}
}

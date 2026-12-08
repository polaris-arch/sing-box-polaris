//go:build linux

package tun

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/mdlayher/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"golang.org/x/sys/unix"
)

func TestNFTExclusiveCommit(t *testing.T) {
	for _, failure := range []error{nil, syscall.EEXIST, syscall.EPERM} {
		name := "success"
		if failure != nil {
			name = failure.Error()
		}
		t.Run(name, func(t *testing.T) {
			sent := false
			nft, err := nftables.New(nftables.WithTestDial(func(messages []netlink.Message) ([]netlink.Message, error) {
				sent = true
				if len(messages) != 3 {
					t.Fatalf("unexpected transaction: %d messages", len(messages))
				}
				msg := messages[1]
				if uint16(msg.Header.Type) != unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWTABLE || msg.Header.Flags&netlink.Excl == 0 {
					t.Fatalf("table creation is not exclusive: %+v", msg.Header)
				}
				if failure != nil {
					return nil, failure
				}
				return []netlink.Message{{Header: netlink.Header{Type: netlink.Error}, Data: []byte{0, 0, 0, 0}}}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			nft.CreateTable(&nftables.Table{Name: "test", Family: nftables.TableFamilyINet})
			r := &autoRedirect{useNFTables: true}
			err = r.commitNFTables(nft)
			if !sent || !errors.Is(err, failure) {
				t.Fatalf("sent=%v err=%v want=%v", sent, err, failure)
			}
			if r.firewallSetupAttempted.Load() != (failure == nil) {
				t.Fatal("cleanup armed without confirmed commit")
			}
			if failure != nil {
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestNFTSourceAddressMatchesBothFamilies(t *testing.T) {
	for _, test := range []struct {
		address        netip.Addr
		family         byte
		offset, length uint32
	}{
		{netip.MustParseAddr("172.19.0.1"), unix.NFPROTO_IPV4, 12, 4},
		{netip.MustParseAddr("fdfe:dcba:9876::1"), unix.NFPROTO_IPV6, 8, 16},
	} {
		exprs := nftablesSourceAddress(test.address)
		family, payload, address := exprs[1].(*expr.Cmp), exprs[2].(*expr.Payload), exprs[3].(*expr.Cmp)
		if family.Data[0] != test.family || payload.Base != expr.PayloadBaseNetworkHeader || payload.Offset != test.offset || payload.Len != test.length {
			t.Fatalf("%s: family %v payload %+v", test.address, family.Data, payload)
		}
		if got, _ := netip.AddrFromSlice(address.Data); got != test.address {
			t.Fatalf("%s: matched %s", test.address, got)
		}
	}
}

func TestNFTJoinedPickup(t *testing.T) {
	for _, test := range []struct {
		family         nftables.TableFamily
		name           string
		offset, length uint32
	}{
		{nftables.TableFamilyIPv4, "inet4_joined_address_set", 16, 4},
		{nftables.TableFamilyIPv6, "inet6_joined_address_set", 24, 16},
	} {
		set := nftablesJoinedAddressSet(&nftables.Table{}, test.family)
		exprs := nftablesJoinedPickup(set, test.family, unix.IPPROTO_TCP)
		family, destination, lookup := exprs[1].(*expr.Cmp), exprs[2].(*expr.Payload), exprs[3].(*expr.Lookup)
		if family.Data[0] != byte(test.family) || destination.Base != expr.PayloadBaseNetworkHeader || destination.Offset != test.offset || destination.Len != test.length || lookup.SetName != test.name || lookup.SetID != set.ID || lookup.Invert {
			t.Fatalf("%s: family %v destination %+v lookup %+v", test.name, family.Data, destination, lookup)
		}
		protocol, state, stateNew := exprs[5].(*expr.Cmp), exprs[7].(*expr.Bitwise), exprs[8].(*expr.Cmp)
		if protocol.Data[0] != unix.IPPROTO_TCP || binaryutil.NativeEndian.Uint32(state.Mask) != expr.CtStateBitNEW || stateNew.Op != expr.CmpOpNeq {
			t.Fatalf("%s: protocol %v state %+v %+v", test.name, protocol.Data, state, stateNew)
		}
		flags, syn, withoutSYN := exprs[9].(*expr.Payload), exprs[10].(*expr.Bitwise), exprs[11].(*expr.Cmp)
		if flags.Base != expr.PayloadBaseTransportHeader || flags.Offset != 13 || syn.Mask[0] != 0x02 || withoutSYN.Op != expr.CmpOpEq || withoutSYN.Data[0] != 0 {
			t.Fatalf("%s: flags %+v %+v %+v", test.name, flags, syn, withoutSYN)
		}
		// Any new UDP flow: no flags to tell a resumed one.
		exprs = nftablesJoinedPickup(set, test.family, unix.IPPROTO_UDP)
		if protocol = exprs[5].(*expr.Cmp); len(exprs) != 9 || protocol.Data[0] != unix.IPPROTO_UDP {
			t.Fatalf("%s: udp %d exprs, protocol %v", test.name, len(exprs), protocol.Data)
		}
	}
}

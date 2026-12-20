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
		{nftables.TableFamilyIPv4, "inet4", 12, 4},
		{nftables.TableFamilyIPv6, "inet6", 8, 16},
	} {
		joinedAddresses, joinedFlows, leftAddresses := nftablesReclassifiedSets(&nftables.Table{}, test.family)
		if joinedAddresses.Name != test.name+"_joined_address_set" || leftAddresses.Name != test.name+"_left_address_set" || joinedAddresses.ID == leftAddresses.ID {
			t.Fatalf("%s: address sets %+v %+v", test.name, joinedAddresses, leftAddresses)
		}
		// A new TCP flow without SYN to a joined address: picked up mid-stream.
		exprs := nftablesJoinedTCPPickup(joinedAddresses, test.family)
		family, protocol, state, stateNew := exprs[1].(*expr.Cmp), exprs[3].(*expr.Cmp), exprs[5].(*expr.Bitwise), exprs[6].(*expr.Cmp)
		if family.Data[0] != byte(test.family) || protocol.Data[0] != unix.IPPROTO_TCP || binaryutil.NativeEndian.Uint32(state.Mask) != expr.CtStateBitNEW || stateNew.Op != expr.CmpOpNeq {
			t.Fatalf("%s: family %v protocol %v state %+v %+v", test.name, family.Data, protocol.Data, state, stateNew)
		}
		flags, syn, withoutSYN := exprs[7].(*expr.Payload), exprs[8].(*expr.Bitwise), exprs[9].(*expr.Cmp)
		if flags.Base != expr.PayloadBaseTransportHeader || flags.Offset != 13 || syn.Mask[0] != 0x02 || withoutSYN.Op != expr.CmpOpEq || withoutSYN.Data[0] != 0 {
			t.Fatalf("%s: flags %+v %+v %+v", test.name, flags, syn, withoutSYN)
		}
		destination, lookup := exprs[len(exprs)-2].(*expr.Payload), exprs[len(exprs)-1].(*expr.Lookup)
		if destination.Offset != test.offset+test.length || destination.Len != test.length || lookup.SetName != joinedAddresses.Name || lookup.Invert {
			t.Fatalf("%s: destination %+v lookup %+v", test.name, destination, lookup)
		}
		r := autoRedirect{tunOptions: &Options{Name: "tun0", AutoRedirectMarkMode: true, AutoRedirectInputMark: 0x2023, AutoRedirectOutputMark: 0x2024}, ctMarkMask: 0x2027}
		fromTun := r.nftablesLeftUDPPickup(leftAddresses, test.family)[1]
		if fromTun[0].(*expr.Meta).Key != expr.MetaKeyIIFNAME || fromTun[1].(*expr.Cmp).Op != expr.CmpOpEq ||
			string(fromTun[1].(*expr.Cmp).Data) != string(nftablesIfname("tun0")) || fromTun[5].(*expr.Cmp).Data[0] != unix.IPPROTO_UDP ||
			fromTun[6].(*expr.Ct).Key != expr.CtKeyMARK || fromTun[8].(*expr.Cmp).Op != expr.CmpOpEq ||
			binaryutil.NativeEndian.Uint32(fromTun[8].(*expr.Cmp).Data) != r.tunOptions.AutoRedirectOutputMark ||
			fromTun[len(fromTun)-1].(*expr.Lookup).SetID != leftAddresses.ID {
			t.Fatalf("%s: late TUN reply must match bypass mark and departed client", test.name)
		}
		// A new UDP flow in the joined flow set: source . source port .
		// destination . destination port, from the server to the device,
		// filling the registers from 8 up to the key length.
		rules := r.nftablesJoinedUDPPickup(joinedFlows, test.family)
		exprs = rules[0]
		late := rules[1]
		if late[4].(*expr.Meta).Key != expr.MetaKeyIIFNAME || late[5].(*expr.Cmp).Op != expr.CmpOpNeq ||
			late[6].(*expr.Ct).Key != expr.CtKeyMARK || binaryutil.NativeEndian.Uint32(late[8].(*expr.Cmp).Data) != r.tunOptions.AutoRedirectInputMark ||
			late[len(late)-1].(*expr.Lookup).SetID != joinedFlows.ID {
			t.Fatalf("%s: late direct reply must match the redirected tuple outside tun", test.name)
		}
		if protocol = exprs[3].(*expr.Cmp); len(exprs) != 12 || protocol.Data[0] != unix.IPPROTO_UDP {
			t.Fatalf("%s: udp %d exprs, protocol %v", test.name, len(exprs), protocol.Data)
		}
		key := exprs[len(exprs)-5:]
		if lookup = key[4].(*expr.Lookup); lookup.SourceRegister != 8 || lookup.SetName != test.name+"_joined_flow_set" || lookup.SetID != joinedFlows.ID || lookup.Invert {
			t.Fatalf("%s: lookup %+v", test.name, lookup)
		}
		register := uint32(8)
		for i, want := range []struct {
			base           expr.PayloadBase
			offset, length uint32
		}{
			{expr.PayloadBaseNetworkHeader, test.offset, test.length},
			{expr.PayloadBaseTransportHeader, 0, 2},
			{expr.PayloadBaseNetworkHeader, test.offset + test.length, test.length},
			{expr.PayloadBaseTransportHeader, 2, 2},
		} {
			field := key[i].(*expr.Payload)
			if field.DestRegister != register || field.Base != want.base || field.Offset != want.offset || field.Len != want.length {
				t.Fatalf("%s: field %d %+v, register %d", test.name, i, field, register)
			}
			register += (want.length + 3) / 4
		}
		if (register-8)*4 != joinedFlows.KeyType.Bytes || !joinedFlows.Concatenation {
			t.Fatalf("%s: key fills %d registers, set key %d bytes", test.name, register-8, joinedFlows.KeyType.Bytes)
		}
	}
}

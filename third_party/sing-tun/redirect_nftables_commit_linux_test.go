//go:build linux

package tun

import (
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/mdlayher/netlink"
	"github.com/sagernet/nftables"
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

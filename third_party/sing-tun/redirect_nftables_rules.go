//go:build linux

package tun

import (
	"net"
	"net/netip"
	"slices"
	_ "unsafe"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"github.com/sagernet/nftables/userdata"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/ranges"

	"golang.org/x/sys/unix"
)

//go:linkname allocSetID github.com/sagernet/nftables.allocSetID
var allocSetID uint32

func init() {
	allocSetID = 14
}

func (r *autoRedirect) nftablesCreateAddressSets(
	nft *nftables.Conn, table *nftables.Table,
	addresses routeAddresses, update bool,
) error {
	if r.hasRouteAddressConfig() {
		if r.enableIPv4 {
			_, err := nftablesCreateIPSet(nft, table, 1, "inet4_route_address_set", nftables.TableFamilyIPv4, nil, addresses.include4, true, update)
			if err != nil {
				return E.Cause(err, "create ipv4 route address set")
			}
		}
		if r.enableIPv6 {
			_, err := nftablesCreateIPSet(nft, table, 2, "inet6_route_address_set", nftables.TableFamilyIPv6, nil, addresses.include6, true, update)
			if err != nil {
				return E.Cause(err, "create ipv6 route address set")
			}
		}
	}
	if r.hasRouteExcludeAddressConfig() {
		if r.enableIPv4 {
			_, err := nftablesCreateIPSet(nft, table, 3, "inet4_route_exclude_address_set", nftables.TableFamilyIPv4, nil, addresses.exclude4, false, update)
			if err != nil {
				return E.Cause(err, "create ipv4 route exclude address set")
			}
		}
		if r.enableIPv6 {
			_, err := nftablesCreateIPSet(nft, table, 4, "inet6_route_exclude_address_set", nftables.TableFamilyIPv6, nil, addresses.exclude6, false, update)
			if err != nil {
				return E.Cause(err, "create ipv6 route exclude address set")
			}
		}
	}
	return nil
}

func (r *autoRedirect) nftablesCreateLocalAddressSets(
	nft *nftables.Conn, table *nftables.Table,
	localAddresses []netip.Prefix, lastAddresses []netip.Prefix,
) error {
	if r.enableIPv4 || !r.fibAddrType || r.tunOptions.StrictRoute {
		localAddresses4 := common.Filter(localAddresses, func(it netip.Prefix) bool {
			return it.Addr().Is4()
		})
		var update bool
		if len(lastAddresses) != 0 {
			if !slices.Equal(localAddresses4, common.Filter(lastAddresses, func(it netip.Prefix) bool {
				return it.Addr().Is4()
			})) {
				update = true
			}
		}
		if len(lastAddresses) == 0 || update {
			_, err := nftablesCreateIPSet(nft, table, 5, "inet4_local_address_set", nftables.TableFamilyIPv4, nil, localAddresses4, false, update)
			if err != nil {
				return E.Cause(err, "create ipv4 local address set")
			}
		}
	}
	if r.enableIPv6 || !r.fibAddrType || r.tunOptions.StrictRoute {
		localAddresses6 := common.Filter(localAddresses, func(it netip.Prefix) bool {
			return it.Addr().Is6()
		})
		var update bool
		if len(lastAddresses) != 0 {
			if !slices.Equal(localAddresses6, common.Filter(lastAddresses, func(it netip.Prefix) bool {
				return it.Addr().Is6()
			})) {
				update = true
			}
		}
		if len(lastAddresses) == 0 || update {
			_, err := nftablesCreateIPSet(nft, table, 6, "inet6_local_address_set", nftables.TableFamilyIPv6, nil, localAddresses6, false, update)
			if err != nil {
				return E.Cause(err, "create ipv6 local address set")
			}
		}
	}
	return nil
}

func (r *autoRedirect) nftablesCreateLoopbackAddressSets(
	nft *nftables.Conn, table *nftables.Table,
) error {
	if r.enableIPv4 && len(r.tunOptions.Inet4LoopbackAddress) > 0 {
		_, err := nftablesCreateIPConst(nft, table, 7, "inet4_local_redirect_address_set", nftables.TableFamilyIPv4, r.tunOptions.Inet4LoopbackAddress)
		if err != nil {
			return E.Cause(err, "create ipv4 loopback address set")
		}
	}
	if r.enableIPv6 && len(r.tunOptions.Inet6LoopbackAddress) > 0 {
		_, err := nftablesCreateIPConst(nft, table, 8, "inet6_local_redirect_address_set", nftables.TableFamilyIPv6, r.tunOptions.Inet6LoopbackAddress)
		if err != nil {
			return E.Cause(err, "create ipv6 loopback address set")
		}
	}
	return nil
}

func (r *autoRedirect) nftablesCreateExcludeRules(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) error {
	if r.tunOptions.AutoRedirectMarkMode && chain.Hooknum == nftables.ChainHookOutput && chain.Type != nftables.ChainTypeFilter && chain.Name != "output_prematch" {
		if chain.Type == nftables.ChainTypeRoute {
			ipProto := &nftables.Set{
				Table:     table,
				Anonymous: true,
				Constant:  true,
				KeyType:   nftables.TypeInetProto,
			}
			err := nft.AddSet(ipProto, []nftables.SetElement{
				{Key: []byte{unix.IPPROTO_UDP}},
				{Key: []byte{unix.IPPROTO_ICMP}},
				{Key: []byte{unix.IPPROTO_ICMPV6}},
			})
			if err != nil {
				return E.Cause(err, "add ip protocol set")
			}
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: []expr.Any{
					&expr.Meta{
						Key:      expr.MetaKeyL4PROTO,
						Register: 1,
					},
					&expr.Lookup{
						SourceRegister: 1,
						SetID:          ipProto.ID,
						SetName:        ipProto.Name,
						Invert:         true,
					},
					&expr.Verdict{
						Kind: expr.VerdictReturn,
					},
				},
			})
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: append(
				r.nftablesMarkMatch(false, expr.CmpOpEq, r.tunOptions.AutoRedirectOutputMark),
				&expr.Counter{},
				&expr.Verdict{
					Kind: expr.VerdictReturn,
				},
			),
		})
		if chain.Type == nftables.ChainTypeRoute {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: append(
					r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunOptions.AutoRedirectOutputMark),
					&expr.Counter{},
					&expr.Verdict{
						Kind: expr.VerdictReturn,
					},
				),
			})
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: slices.Concat(
					[]expr.Any{
						&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
					},
					r.nftablesMarkMatch(true, expr.CmpOpNeq, r.tunFlowMark),
					[]expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn}},
				),
			})
		}
	}
	if chain.Type == nftables.ChainTypeNAT {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: append(
				r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunOptions.AutoRedirectOutputMark),
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictReturn},
			),
		})
		for _, mark := range []uint32{r.tunOptions.AutoRedirectInputMark, r.tunFlowMark} {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: slices.Concat(
					[]expr.Any{
						&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
					},
					r.nftablesMarkMatch(true, expr.CmpOpEq, mark),
					[]expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn}},
				),
			})
		}
	}
	if chain.Hooknum == nftables.ChainHookPrerouting {
		r.nftablesCreateResetReturn(nft, table, chain)
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{
					Key:      expr.MetaKeyIIFNAME,
					Register: 1,
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     nftablesIfname(r.tunOptions.Name),
				},
				&expr.Counter{},
				&expr.Verdict{
					Kind: expr.VerdictReturn,
				},
			},
		})
		r.nftablesAddBridgeIngressReturn(nft, table, chain)
		if len(r.tunOptions.IncludeInterface) > 0 {
			if len(r.tunOptions.IncludeInterface) > 1 {
				includeInterface := &nftables.Set{
					Table:        table,
					Anonymous:    true,
					Constant:     true,
					KeyType:      nftables.TypeIFName,
					KeyByteOrder: binaryutil.NativeEndian,
				}
				err := nft.AddSet(includeInterface, common.Map(r.tunOptions.IncludeInterface, func(it string) nftables.SetElement {
					return nftables.SetElement{
						Key: nftablesIfname(it),
					}
				}))
				if err != nil {
					return E.Cause(err, "add include interface set")
				}
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
						&expr.Lookup{
							SourceRegister: 1,
							SetID:          includeInterface.ID,
							SetName:        includeInterface.Name,
							Invert:         true,
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			} else {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
						&expr.Cmp{
							Op:       expr.CmpOpNeq,
							Register: 1,
							Data:     nftablesIfname(r.tunOptions.IncludeInterface[0]),
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			}
		}

		if len(r.tunOptions.ExcludeInterface) > 0 {
			if len(r.tunOptions.ExcludeInterface) > 1 {
				excludeInterface := &nftables.Set{
					Table:        table,
					Anonymous:    true,
					Constant:     true,
					KeyType:      nftables.TypeIFName,
					KeyByteOrder: binaryutil.NativeEndian,
				}
				err := nft.AddSet(excludeInterface, common.Map(r.tunOptions.ExcludeInterface, func(it string) nftables.SetElement {
					return nftables.SetElement{
						Key: nftablesIfname(it),
					}
				}))
				if err != nil {
					return E.Cause(err, "add exclude interface set")
				}
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
						&expr.Lookup{
							SourceRegister: 1,
							SetID:          excludeInterface.ID,
							SetName:        excludeInterface.Name,
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			} else {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     nftablesIfname(r.tunOptions.ExcludeInterface[0]),
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			}
		}
		if len(r.tunOptions.IncludeMACAddress) > 0 {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: []expr.Any{
					&expr.Meta{Key: expr.MetaKeyIIFTYPE, Register: 1},
					&expr.Cmp{
						Op:       expr.CmpOpNeq,
						Register: 1,
						Data:     binaryutil.NativeEndian.PutUint16(unix.ARPHRD_ETHER),
					},
					&expr.Counter{},
					&expr.Verdict{
						Kind: expr.VerdictReturn,
					},
				},
			})
			if len(r.tunOptions.IncludeMACAddress) > 1 {
				includeMACSet := &nftables.Set{
					Table:     table,
					Anonymous: true,
					Constant:  true,
					KeyType:   nftables.TypeEtherAddr,
				}
				err := nft.AddSet(includeMACSet, common.Map(r.tunOptions.IncludeMACAddress, func(it net.HardwareAddr) nftables.SetElement {
					return nftables.SetElement{
						Key: []byte(it),
					}
				}))
				if err != nil {
					return err
				}
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Payload{
							OperationType: expr.PayloadLoad,
							DestRegister:  1,
							Base:          expr.PayloadBaseLLHeader,
							Offset:        6,
							Len:           6,
						},
						&expr.Lookup{
							SourceRegister: 1,
							SetID:          includeMACSet.ID,
							SetName:        includeMACSet.Name,
							Invert:         true,
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			} else {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Payload{
							OperationType: expr.PayloadLoad,
							DestRegister:  1,
							Base:          expr.PayloadBaseLLHeader,
							Offset:        6,
							Len:           6,
						},
						&expr.Cmp{
							Op:       expr.CmpOpNeq,
							Register: 1,
							Data:     []byte(r.tunOptions.IncludeMACAddress[0]),
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			}
		}
		if len(r.tunOptions.ExcludeMACAddress) > 0 {
			if len(r.tunOptions.ExcludeMACAddress) > 1 {
				excludeMACSet := &nftables.Set{
					Table:     table,
					Anonymous: true,
					Constant:  true,
					KeyType:   nftables.TypeEtherAddr,
				}
				err := nft.AddSet(excludeMACSet, common.Map(r.tunOptions.ExcludeMACAddress, func(it net.HardwareAddr) nftables.SetElement {
					return nftables.SetElement{
						Key: []byte(it),
					}
				}))
				if err != nil {
					return err
				}
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Payload{
							OperationType: expr.PayloadLoad,
							DestRegister:  1,
							Base:          expr.PayloadBaseLLHeader,
							Offset:        6,
							Len:           6,
						},
						&expr.Lookup{
							SourceRegister: 1,
							SetID:          excludeMACSet.ID,
							SetName:        excludeMACSet.Name,
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			} else {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Payload{
							OperationType: expr.PayloadLoad,
							DestRegister:  1,
							Base:          expr.PayloadBaseLLHeader,
							Offset:        6,
							Len:           6,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     []byte(r.tunOptions.ExcludeMACAddress[0]),
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			}
		}
	} else {
		if len(r.tunOptions.IncludeUID) > 0 {
			if len(r.tunOptions.IncludeUID) > 1 || r.tunOptions.IncludeUID[0].Start != r.tunOptions.IncludeUID[0].End {
				includeUID := &nftables.Set{
					Table:     table,
					Anonymous: true,
					Constant:  true,
					Interval:  true,
					KeyType:   nftables.TypeUID,
				}
				err := nft.AddSet(includeUID, common.FlatMap(r.tunOptions.IncludeUID, func(it ranges.Range[uint32]) []nftables.SetElement {
					return []nftables.SetElement{
						{
							Key: binaryutil.NativeEndian.PutUint32(it.Start),
						},
						{
							Key:         binaryutil.NativeEndian.PutUint32(it.End + 1),
							IntervalEnd: true,
						},
					}
				}))
				if err != nil {
					return E.Cause(err, "add include uid set")
				}
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
						&expr.Lookup{
							SourceRegister: 1,
							SetID:          includeUID.ID,
							SetName:        includeUID.Name,
							Invert:         true,
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
					UserData: userdata.AppendString(nil, userdata.TypeComment, "not a bug :("),
				})
			} else {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
						&expr.Cmp{
							Op:       expr.CmpOpNeq,
							Register: 1,
							Data:     binaryutil.NativeEndian.PutUint32(r.tunOptions.IncludeUID[0].Start),
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			}
		}

		if len(r.tunOptions.ExcludeUID) > 0 {
			if len(r.tunOptions.ExcludeUID) > 1 || r.tunOptions.ExcludeUID[0].Start != r.tunOptions.ExcludeUID[0].End {
				excludeUID := &nftables.Set{
					Table:     table,
					Anonymous: true,
					Constant:  true,
					Interval:  true,
					KeyType:   nftables.TypeUID,
				}
				err := nft.AddSet(excludeUID, common.FlatMap(r.tunOptions.ExcludeUID, func(it ranges.Range[uint32]) []nftables.SetElement {
					return []nftables.SetElement{
						{
							Key: binaryutil.NativeEndian.PutUint32(it.Start),
						},
						{
							Key:         binaryutil.NativeEndian.PutUint32(it.End + 1),
							IntervalEnd: true,
						},
					}
				}))
				if err != nil {
					return E.Cause(err, "add exclude uid set")
				}
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
						&expr.Lookup{
							SourceRegister: 1,
							SetID:          excludeUID.ID,
							SetName:        excludeUID.Name,
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
					UserData: userdata.AppendString(nil, userdata.TypeComment, "not a bug :("),
				})
			} else {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: []expr.Any{
						&expr.Meta{Key: expr.MetaKeySKUID, Register: 1},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     binaryutil.NativeEndian.PutUint32(r.tunOptions.ExcludeUID[0].Start),
						},
						&expr.Counter{},
						&expr.Verdict{
							Kind: expr.VerdictReturn,
						},
					},
				})
			}
		}
	}

	if r.tunOptions.DNSModeOrDefault() == DNSModeHijack &&
		(chain.Hooknum == nftables.ChainHookPrerouting ||
			(r.tunOptions.AutoRedirectMarkMode && chain.Hooknum == nftables.ChainHookOutput)) {
		if r.enableIPv4 {
			err := r.nftablesCreateDNSHijackRulesForFamily(nft, table, chain, nftables.TableFamilyIPv4, 5, "inet4_local_address_set")
			if err != nil {
				return E.Cause(err, "create ipv4 dns hijack rules")
			}
		}
		if r.enableIPv6 {
			err := r.nftablesCreateDNSHijackRulesForFamily(nft, table, chain, nftables.TableFamilyIPv6, 6, "inet6_local_address_set")
			if err != nil {
				return E.Cause(err, "create ipv6 dns hijack rules")
			}
		}
	}

	inet4ExcludeAddress := []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")}
	inet6ExcludeAddress := []netip.Prefix{netip.MustParsePrefix("fe80::/10")}
	if !r.fibAddrType {
		inet4ExcludeAddress = append(inet4ExcludeAddress, netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32"))
		inet6ExcludeAddress = append(inet6ExcludeAddress, netip.MustParsePrefix("ff00::/8"))
	}
	inet4ExcludeAddressSet, err := nftablesCreateIPSet(nft, table, 0, "", nftables.TableFamilyIPv4, nil, inet4ExcludeAddress, false, false)
	if err != nil {
		return E.Cause(err, "create ipv4 exclude address set")
	}
	nftablesCreateExcludeDestinationIPSet(nft, table, chain, inet4ExcludeAddressSet.ID, inet4ExcludeAddressSet.Name, nftables.TableFamilyIPv4, false)
	inet6ExcludeAddressSet, err := nftablesCreateIPSet(nft, table, 0, "", nftables.TableFamilyIPv6, nil, inet6ExcludeAddress, false, false)
	if err != nil {
		return E.Cause(err, "create ipv6 exclude address set")
	}
	nftablesCreateExcludeDestinationIPSet(nft, table, chain, inet6ExcludeAddressSet.ID, inet6ExcludeAddressSet.Name, nftables.TableFamilyIPv6, false)

	if r.enableIPv4 || !r.fibAddrType || r.tunOptions.StrictRoute {
		nftablesCreateExcludeDestinationIPSet(nft, table, chain, 5, "inet4_local_address_set", nftables.TableFamilyIPv4, false)
	}
	if r.enableIPv6 || !r.fibAddrType || r.tunOptions.StrictRoute {
		nftablesCreateExcludeDestinationIPSet(nft, table, chain, 6, "inet6_local_address_set", nftables.TableFamilyIPv6, false)
	}
	if r.fibAddrType {
		addressTypes := &nftables.Set{
			Table:        table,
			Anonymous:    true,
			Constant:     true,
			KeyType:      nftables.TypeFIBAddr,
			KeyByteOrder: binaryutil.NativeEndian,
		}
		err = nft.AddSet(addressTypes, []nftables.SetElement{
			{Key: binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL)},
			{Key: binaryutil.NativeEndian.PutUint32(unix.RTN_BROADCAST)},
			{Key: binaryutil.NativeEndian.PutUint32(unix.RTN_MULTICAST)},
		})
		if err != nil {
			return E.Cause(err, "add fib address type set")
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
				&expr.Lookup{
					SourceRegister: 1,
					SetID:          addressTypes.ID,
					SetName:        addressTypes.Name,
				},
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictReturn},
			},
		})
	}

	if r.hasRouteAddressConfig() {
		if r.enableIPv4 {
			nftablesCreateExcludeDestinationIPSet(nft, table, chain, 1, "inet4_route_address_set", nftables.TableFamilyIPv4, true)
		}
		if r.enableIPv6 {
			nftablesCreateExcludeDestinationIPSet(nft, table, chain, 2, "inet6_route_address_set", nftables.TableFamilyIPv6, true)
		}
	}

	if r.hasRouteExcludeAddressConfig() {
		if r.enableIPv4 {
			nftablesCreateExcludeDestinationIPSet(nft, table, chain, 3, "inet4_route_exclude_address_set", nftables.TableFamilyIPv4, false)
		}
		if r.enableIPv6 {
			nftablesCreateExcludeDestinationIPSet(nft, table, chain, 4, "inet6_route_exclude_address_set", nftables.TableFamilyIPv6, false)
		}
	}

	if chain.Type == nftables.ChainTypeNAT || r.tunOptions.ExcludeMPTCP {
		mptcpVerdict := expr.VerdictDrop
		if r.tunOptions.ExcludeMPTCP {
			mptcpVerdict = expr.VerdictReturn
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{
					Key:      expr.MetaKeyL4PROTO,
					Register: 1,
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{unix.IPPROTO_TCP},
				},
				&expr.Exthdr{
					DestRegister: 1,
					Type:         tcpOptionMultipathTCP,
					Offset:       0,
					Len:          1,
					Flags:        unix.NFT_EXTHDR_F_PRESENT,
					Op:           expr.ExthdrOpTcpopt,
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{1},
				},
				&expr.Counter{},
				&expr.Verdict{
					Kind: mptcpVerdict,
				},
			},
		})
	}

	return nil
}

// IPS_DST_NAT in linux/netfilter/nf_conntrack_common.h, not exported by golang.org/x/sys
const conntrackStatusDstNAT = 1 << 5

func (r *autoRedirect) nftablesCreateRedirectPortReject(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain, protocol uint8, port uint16) {
	reject := &expr.Reject{
		Type: unix.NFT_REJECT_TCP_RST,
	}
	if protocol != unix.IPPROTO_TCP {
		reject = &expr.Reject{
			Type: unix.NFT_REJECT_ICMPX_UNREACH,
			Code: unix.NFT_REJECT_ICMPX_PORT_UNREACH,
		}
	}
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{
				Key:      expr.MetaKeyL4PROTO,
				Register: 1,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{protocol},
			},
			&expr.Payload{
				OperationType: expr.PayloadLoad,
				DestRegister:  1,
				Base:          expr.PayloadBaseTransportHeader,
				Offset:        2,
				Len:           2,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     binaryutil.BigEndian.PutUint16(port),
			},
			&expr.Ct{
				Key:      expr.CtKeySTATUS,
				Register: 1,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(conntrackStatusDstNAT),
				Xor:            make([]byte, 4),
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     make([]byte, 4),
			},
			&expr.Counter{},
			reject,
		},
	})
}

func (r *autoRedirect) nftablesCreateMark(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: slices.Concat(
			r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark),
			[]expr.Any{&expr.Counter{}},
			r.nftablesMarkMatch(true, expr.CmpOpNeq, r.tunFlowMark),
			r.nftablesMarkSet(true, r.tunOptions.AutoRedirectInputMark),
		),
	})
}

func (r *autoRedirect) nftablesCreateRedirect(
	nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain,
	exprs ...expr.Any,
) error {
	exprsRedirect := []expr.Any{
		&expr.Meta{
			Key:      expr.MetaKeyL4PROTO,
			Register: 1,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{unix.IPPROTO_TCP},
		},
		&expr.Counter{},
		&expr.Immediate{
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(r.redirectPort()),
		},
		&expr.Redir{
			RegisterProtoMin: 1,
			Flags:            unix.NF_NAT_RANGE_PROTO_SPECIFIED,
		},
		&expr.Verdict{
			Kind: expr.VerdictReturn,
		},
	}
	if len(r.tunOptions.Inet4LoopbackAddress) == 0 && len(r.tunOptions.Inet6LoopbackAddress) == 0 {
		if r.enableIPv4 && !r.enableIPv6 {
			exprs = append(exprs,
				&expr.Meta{
					Key:      expr.MetaKeyNFPROTO,
					Register: 1,
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{uint8(nftables.TableFamilyIPv4)},
				})
		} else if !r.enableIPv4 && r.enableIPv6 {
			exprs = append(exprs,
				&expr.Meta{
					Key:      expr.MetaKeyNFPROTO,
					Register: 1,
				},
				&expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{uint8(nftables.TableFamilyIPv6)},
				})
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: append(exprs, exprsRedirect...),
		})
	} else {
		if r.enableIPv4 {
			exprs4 := exprs
			if len(r.tunOptions.Inet4LoopbackAddress) > 0 {
				exprs4 = append(exprs4, nftablesCreateDestinationIPSetExprs(7, "inet4_local_redirect_address_set", nftables.TableFamilyIPv4, true)...)
			} else {
				exprs4 = append(exprs4, &expr.Meta{
					Key:      expr.MetaKeyNFPROTO,
					Register: 1,
				}, &expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{uint8(nftables.TableFamilyIPv4)},
				})
			}
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: append(exprs4, exprsRedirect...),
			})
		}
		if r.enableIPv6 {
			exprs6 := exprs
			if len(r.tunOptions.Inet6LoopbackAddress) > 0 {
				exprs6 = append(exprs6, nftablesCreateDestinationIPSetExprs(8, "inet6_local_redirect_address_set", nftables.TableFamilyIPv6, true)...)
			} else {
				exprs6 = append(exprs6, &expr.Meta{
					Key:      expr.MetaKeyNFPROTO,
					Register: 1,
				}, &expr.Cmp{
					Op:       expr.CmpOpEq,
					Register: 1,
					Data:     []byte{uint8(nftables.TableFamilyIPv6)},
				})
			}
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: append(exprs6, exprsRedirect...),
			})
		}
	}
	return nil
}

func (r *autoRedirect) nftablesCreateLoopbackReroute(
	nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain,
) error {
	exprs := slices.Concat([]expr.Any{
		&expr.Meta{
			Key:      expr.MetaKeyL4PROTO,
			Register: 1,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{unix.IPPROTO_TCP},
		},
	}, r.nftablesMarkMatch(false, expr.CmpOpNeq, r.tunOptions.AutoRedirectInputMark))
	var exprs4 []expr.Any
	if r.enableIPv4 && len(r.tunOptions.Inet4LoopbackAddress) > 0 {
		exprs4 = slices.Concat(exprs, nftablesCreateDestinationIPSetExprs(7, "inet4_local_redirect_address_set", nftables.TableFamilyIPv4, false))
	}
	var exprs6 []expr.Any
	if r.enableIPv6 && len(r.tunOptions.Inet6LoopbackAddress) > 0 {
		exprs6 = slices.Concat(exprs, nftablesCreateDestinationIPSetExprs(8, "inet6_local_redirect_address_set", nftables.TableFamilyIPv6, false))
	}
	exprsCreateMark := append(r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark), &expr.Counter{})
	if chain.Hooknum != nftables.ChainHookPrerouting {
		exprsCreateMark = append(exprsCreateMark, r.nftablesMarkSet(true, r.tunOptions.AutoRedirectInputMark)...)
	}
	if len(exprs4) > 0 {
		exprs4 = append(exprs4, exprsCreateMark...)
	}
	if len(exprs6) > 0 {
		exprs6 = append(exprs6, exprsCreateMark...)
	}
	if len(exprs4) > 0 {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: exprs4,
		})
	}
	if len(exprs6) > 0 {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: exprs6,
		})
	}
	return nil
}

func (r *autoRedirect) nftablesCreateDNSHijackRulesForFamily(
	nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain,
	family nftables.TableFamily, setID uint32, setName string,
) error {
	var (
		dnsServers []netip.Addr
		err        error
	)
	if family == nftables.TableFamilyIPv4 {
		dnsServers, err = r.tunOptions.Inet4DNSAddress()
	} else {
		dnsServers, err = r.tunOptions.Inet6DNSAddress()
	}
	if err != nil {
		return err
	}
	if len(dnsServers) == 0 {
		return nil
	}
	matchFamily := []expr.Any{
		&expr.Meta{
			Key:      expr.MetaKeyNFPROTO,
			Register: 1,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{uint8(family)},
		},
	}
	matchPort := []expr.Any{
		&expr.Payload{
			OperationType: expr.PayloadLoad,
			DestRegister:  1,
			Base:          expr.PayloadBaseTransportHeader,
			Offset:        2,
			Len:           2,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     binaryutil.BigEndian.PutUint16(53),
		},
		&expr.Counter{},
	}
	bypass := []expr.Any{
		&expr.Verdict{
			Kind: expr.VerdictReturn,
		},
	}
	hijack := bypass
	if chain.Type == nftables.ChainTypeNAT {
		hijack = nil
		if r.tunOptions.AutoRedirectMarkMode {
			hijack = slices.Concat(
				r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark),
				r.nftablesMarkSet(true, r.tunOptions.AutoRedirectInputMark),
			)
		}
		hijack = append(hijack,
			&expr.Immediate{
				Register: 1,
				Data:     dnsServers[0].AsSlice(),
			},
			&expr.NAT{
				Type:       expr.NATTypeDestNAT,
				Family:     uint32(family),
				RegAddrMin: 1,
			},
		)
	}
	var matches, verdicts [][]expr.Any
	if chain.Hooknum == nftables.ChainHookOutput {
		// The DNAT target still runs for loopback-destined packets, but the
		// reroute that follows it refuses a loopback source on a non-loopback
		// device and drops the packet.
		matches = [][]expr.Any{{
			&expr.Meta{
				Key:      expr.MetaKeyOIFNAME,
				Register: 1,
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     nftablesIfname("lo"),
			},
		}}
		verdicts = [][]expr.Any{hijack}
	} else if family == nftables.TableFamilyIPv4 {
		matches = [][]expr.Any{{
			&expr.Payload{
				OperationType: expr.PayloadLoad,
				DestRegister:  1,
				Base:          expr.PayloadBaseNetworkHeader,
				Offset:        12,
				Len:           2,
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{169, 254},
			},
		}, {
			&expr.Payload{
				OperationType: expr.PayloadLoad,
				DestRegister:  1,
				Base:          expr.PayloadBaseNetworkHeader,
				Offset:        12,
				Len:           4,
			},
			&expr.Lookup{
				SourceRegister: 1,
				SetID:          setID,
				SetName:        setName,
			},
		}}
		verdicts = [][]expr.Any{hijack, hijack}
	} else {
		matchLinkLocal := []expr.Any{
			&expr.Payload{
				OperationType: expr.PayloadLoad,
				DestRegister:  1,
				Base:          expr.PayloadBaseNetworkHeader,
				Offset:        8,
				Len:           2,
			},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            2,
				Mask:           []byte{0xff, 0xc0},
				Xor:            []byte{0x00, 0x00},
			},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     []byte{0xfe, 0x80},
			},
		}
		if chain.Type == nftables.ChainTypeNAT && r.redirectServer != nil && r.redirectServer.packetConn != nil {
			redirectPorts := []uint16{r.redirectServer.Port(), r.redirectServer.PacketPort()}
			for i, protocol := range []uint8{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
				nft.AddRule(&nftables.Rule{
					Table: table,
					Chain: chain,
					Exprs: slices.Concat(matchFamily, matchLinkLocal, []expr.Any{
						&expr.Meta{
							Key:      expr.MetaKeyL4PROTO,
							Register: 1,
						},
						&expr.Cmp{
							Op:       expr.CmpOpEq,
							Register: 1,
							Data:     []byte{protocol},
						},
					}, matchPort, []expr.Any{
						&expr.Immediate{
							Register: 1,
							Data:     binaryutil.BigEndian.PutUint16(redirectPorts[i]),
						},
						&expr.Redir{
							RegisterProtoMin: 1,
							Flags:            unix.NF_NAT_RANGE_PROTO_SPECIFIED,
						},
					}),
				})
			}
		}
		matches = [][]expr.Any{matchLinkLocal, {
			&expr.Payload{
				OperationType: expr.PayloadLoad,
				DestRegister:  1,
				Base:          expr.PayloadBaseNetworkHeader,
				Offset:        8,
				Len:           16,
			},
			&expr.Lookup{
				SourceRegister: 1,
				SetID:          setID,
				SetName:        setName,
			},
		}}
		verdicts = [][]expr.Any{bypass, hijack}
	}
	for i, match := range matches {
		ipProto := &nftables.Set{
			Table:     table,
			Anonymous: true,
			Constant:  true,
			KeyType:   nftables.TypeInetProto,
		}
		err = nft.AddSet(ipProto, []nftables.SetElement{
			{Key: []byte{unix.IPPROTO_TCP}},
			{Key: []byte{unix.IPPROTO_UDP}},
		})
		if err != nil {
			return E.Cause(err, "add dns protocol set")
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(matchFamily, match, []expr.Any{
				&expr.Meta{
					Key:      expr.MetaKeyL4PROTO,
					Register: 1,
				},
				&expr.Lookup{
					SourceRegister: 1,
					SetID:          ipProto.ID,
					SetName:        ipProto.Name,
				},
			}, matchPort, verdicts[i]),
		})
	}
	return nil
}

func (r *autoRedirect) nftablesUnreachableFamily() nftables.TableFamily {
	if (r.enableIPv4 && r.enableIPv6) || !r.tunOptions.StrictRoute {
		return nftables.TableFamilyUnspecified
	}
	if r.enableIPv4 {
		return nftables.TableFamilyIPv6
	}
	return nftables.TableFamilyIPv4
}

func (r *autoRedirect) nftablesCreateUnreachable(
	nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain,
) {
	family := r.nftablesUnreachableFamily()
	if family == nftables.TableFamilyUnspecified {
		return
	}
	exprs := []expr.Any{
		&expr.Meta{
			Key:      expr.MetaKeyNFPROTO,
			Register: 1,
		},
		&expr.Cmp{
			Op:       expr.CmpOpEq,
			Register: 1,
			Data:     []byte{uint8(family)},
		},
		&expr.Counter{},
	}
	switch {
	case chain.Type == nftables.ChainTypeRoute:
		exprs = append(exprs, &expr.Verdict{
			Kind: expr.VerdictReturn,
		})
	case chain.Hooknum == nftables.ChainHookPrerouting && !r.preroutingReject:
		exprs = slices.Concat(
			exprs,
			r.nftablesMarkSet(false, r.tunOptions.AutoRedirectResetMark),
			[]expr.Any{&expr.Verdict{Kind: expr.VerdictReturn}},
		)
	default:
		exprs = append(exprs, &expr.Reject{})
	}
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: exprs,
	})
}

func (r *autoRedirect) nftablesCreateResetReturn(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	if r.preroutingReject {
		return
	}
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: append(
			r.nftablesMarkMatch(false, expr.CmpOpEq, r.tunOptions.AutoRedirectResetMark),
			&expr.Verdict{Kind: expr.VerdictReturn},
		),
	})
}

func (r *autoRedirect) nftablesCreateResetReject(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	family := r.nftablesUnreachableFamily()
	if family != nftables.TableFamilyUnspecified {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(
				[]expr.Any{
					&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{uint8(family)}},
				},
				r.nftablesMarkMatch(false, expr.CmpOpEq, r.tunOptions.AutoRedirectResetMark),
				[]expr.Any{&expr.Counter{}, &expr.Reject{}},
			),
		})
	}
	r.nftablesCreateTCPReset(nft, table, chain)
}

func (r *autoRedirect) nftablesCreateTCPReset(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: slices.Concat(
			[]expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			},
			r.nftablesMarkMatch(false, expr.CmpOpEq, r.tunOptions.AutoRedirectResetMark),
			[]expr.Any{
				&expr.Counter{},
				&expr.Reject{Type: unix.NFT_REJECT_TCP_RST},
			},
		),
	})
}

// nftablesCreateReclassifiedReset resets the forwarded flows of the neighbors
// the rules redirect differently, those ResetReclassified writes to the
// reclassified sets before deleting their conntrack entries. A server that keeps
// sending resumes a deleted flow as a new entry originated from the server,
// which the rules never redirect. For TCP picked up mid-stream towards a joined
// address, that of a neighbor the rules newly redirect, its first packet marks
// the entry and still reaches the device; every later packet, the answer of
// the device included, is rejected with a reset to its sender, so both ends
// close and the device reconnects through the rules. A new TCP flow without
// SYN is no new connection. A new UDP flow cannot tell a resumed one, so only
// the joined flows, those conntrack held at the reset, are dropped, and the
// next packet of the device starts its own entry and meets the rules. A UDP
// flow the tun device starts towards a left address, that of a neighbor the
// rules no longer redirect, is a proxied session resumed and is dropped: the
// device sends its next packet through its new route.
func (r *autoRedirect) nftablesCreateReclassifiedReset(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) error {
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: slices.Concat(
			[]expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			},
			r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunOptions.AutoRedirectResetMark),
			[]expr.Any{&expr.Counter{}, &expr.Reject{Type: unix.NFT_REJECT_TCP_RST}},
		),
	})
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		if family == nftables.TableFamilyIPv4 && !r.enableIPv4 || family == nftables.TableFamilyIPv6 && !r.enableIPv6 {
			continue
		}
		joinedAddresses, joinedFlows, leftAddresses := nftablesReclassifiedSets(table, family)
		elements := r.nftablesReclassifiedElements(family)
		for i, set := range []*nftables.Set{joinedAddresses, joinedFlows, leftAddresses} {
			err := nft.AddSet(set, elements[i])
			if err != nil {
				return err
			}
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(
				nftablesJoinedTCPPickup(joinedAddresses, family),
				[]expr.Any{&expr.Counter{}},
				r.nftablesMarkSet(true, r.tunOptions.AutoRedirectResetMark),
			),
		})
		// A late direct reply can arrive either before the client sends
		// again or on the new redirected socket's established tuple.
		// Keep replies from the tun and flows that still bypass it.
		for _, match := range r.nftablesJoinedUDPPickup(joinedFlows, family) {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: append(match, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}),
			})
		}
		for _, match := range r.nftablesLeftUDPPickup(leftAddresses, family) {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: append(match, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictDrop}),
			})
		}
	}
	return nil
}

// nftablesReclassifiedSets are the sets of family written by ResetReclassified
// and refilled by each table replacement: the joined addresses, the joined UDP
// flows, server address . server port . device address . device port, and the
// left addresses.
func nftablesReclassifiedSets(table *nftables.Table, family nftables.TableFamily) (joinedAddresses, joinedFlows, leftAddresses *nftables.Set) {
	name, id, address := "inet4", uint32(9), nftables.TypeIPAddr
	if family == nftables.TableFamilyIPv6 {
		name, id, address = "inet6", 12, nftables.TypeIP6Addr
	}
	return &nftables.Set{Table: table, ID: id, Name: name + "_joined_address_set", KeyType: address},
		&nftables.Set{
			Table: table, ID: id + 1, Name: name + "_joined_flow_set", Concatenation: true,
			KeyType: nftables.MustConcatSetType(address, nftables.TypeInetService, address, nftables.TypeInetService),
		},
		&nftables.Set{Table: table, ID: id + 2, Name: name + "_left_address_set", KeyType: address}
}

func nftablesFlow(family nftables.TableFamily, protocol byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(family)}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protocol}},
	}
}

// nftablesNewFlow matches a packet of family and protocol that starts a
// conntrack entry.
func nftablesNewFlow(family nftables.TableFamily, protocol byte) []expr.Any {
	return append(nftablesFlow(family, protocol),
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: make([]byte, 4)},
	)
}

// nftablesJoinedTCPPickup matches a TCP packet without SYN to an address in set
// that starts a conntrack entry: conntrack picked its flow up mid-stream.
func nftablesJoinedTCPPickup(set *nftables.Set, family nftables.TableFamily) []expr.Any {
	return slices.Concat(
		nftablesNewFlow(family, unix.IPPROTO_TCP),
		[]expr.Any{
			&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x02}, Xor: []byte{0}},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
		},
		nftablesCreateDestinationIPSetExprs(set.ID, set.Name, family, false),
	)
}

// A new bypass flow may already own the tuple when the last TUN reply
// arrives. It then has the bypass mark instead of starting a new entry.
func (r *autoRedirect) nftablesLeftUDPPickup(set *nftables.Set, family nftables.TableFamily) [][]expr.Any {
	fromTun := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(r.tunOptions.Name)},
	}
	dst := nftablesCreateDestinationIPSetExprs(set.ID, set.Name, family, false)
	rules := [][]expr.Any{slices.Concat(fromTun, nftablesNewFlow(family, unix.IPPROTO_UDP), dst)}
	if r.tunOptions.AutoRedirectMarkMode {
		rules = append(rules, slices.Concat(fromTun, nftablesFlow(family, unix.IPPROTO_UDP),
			r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunOptions.AutoRedirectOutputMark), dst))
	}
	return rules
}

// The server-to-client key fills the 32-bit registers from 8, each field padded.
func (r *autoRedirect) nftablesJoinedUDPPickup(set *nftables.Set, family nftables.TableFamily) [][]expr.Any {
	source, length := uint32(12), uint32(4)
	if family == nftables.TableFamilyIPv6 {
		source, length = 8, 16
	}
	words := length / 4
	key := []expr.Any{
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 8, Base: expr.PayloadBaseNetworkHeader, Offset: source, Len: length},
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 8 + words, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 9 + words, Base: expr.PayloadBaseNetworkHeader, Offset: source + length, Len: length},
		&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 9 + 2*words, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Lookup{SourceRegister: 8, SetID: set.ID, SetName: set.Name},
	}
	return [][]expr.Any{
		slices.Concat(nftablesNewFlow(family, unix.IPPROTO_UDP), key),
		slices.Concat(nftablesFlow(family, unix.IPPROTO_UDP), []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: nftablesIfname(r.tunOptions.Name)},
		}, r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunOptions.AutoRedirectInputMark), key),
	}
}

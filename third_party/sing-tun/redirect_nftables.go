//go:build linux

package tun

import (
	"bytes"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/netlink"
	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// NFT_TABLE_F_OWNER without NFT_TABLE_F_PERSIST ties the table lifetime to
// this socket. Older kernels must reject the transaction, never fall back to
// unowned tables. The connection is opened inside the caller's target netns.
const nftTableFlagOwner uint32 = 0x2

func (r *autoRedirect) setupNFTables(addresses routeAddresses) error {
	return r.setupNFTablesWithOwner(addresses, func() (*nftables.Conn, error) {
		return nftables.New(nftables.AsLasting())
	})
}

func (r *autoRedirect) setupNFTablesWithOwner(addresses routeAddresses, openOwner func() (*nftables.Conn, error)) (setupErr error) {
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	if r.nftClosed || r.nftConn != nil {
		return E.New("nftables owner is closed or already started")
	}
	nft, err := openOwner()
	if err != nil {
		return E.Cause(err, "create nftables connection")
	}
	r.nftConn = nft
	defer func() {
		if setupErr != nil {
			setupErr = E.Cause(setupErr, "setup owned nftables table (kernel OWNER support required; no fallback)")
			// Set creation may Flush before commitNFTables. Close even when the
			// final commit was never reached or its acknowledgement is uncertain.
			if r.fw4RulesPath != "" {
				setupErr = E.Errors(setupErr, r.configureOpenWRTFirewall4(nft, true))
			}
			setupErr = E.Errors(setupErr, nft.CloseLasting())
			r.nftConn = nil
			r.nftClosed = true
		}
	}()

	err = r.interfaceFinder.Update()
	if err != nil {
		return E.Cause(err, "update interfaces")
	}
	r.localAddresses = common.FlatMap(r.interfaceFinder.Interfaces(), func(it control.Interface) []netip.Prefix {
		return common.Filter(it.Addresses, func(prefix netip.Prefix) bool {
			return it.Name == "lo" || prefix.Addr().IsGlobalUnicast() || (!r.fibAddrType && prefix.Addr().IsLinkLocalUnicast())
		})
	})
	err = r.nftablesCreateTable(nft, addresses)
	if err != nil {
		return err
	}

	err = r.commitNFTables(nft)
	if err != nil {
		return err
	}
	// External fw4 side effects must not precede the atomic table commit.
	err = r.configureOpenWRTFirewall4(nft, false)
	if err != nil {
		return E.Cause(err, "configure openwrt firewall4")
	}
	if r.tunOptions.NetNs == "" {
		r.startDockerFirewallMonitor()
		err = r.configureDockerFirewall(false)
		if err != nil && r.logger != nil {
			r.logger.Warn("configure docker firewall: ", err)
		}
	}

	r.registerNetworkCallback(func() {
		updateErr := runInNetworkNamespace(r.tunOptions.NetNs, r.updateNetworkAddresses)
		if updateErr != nil {
			r.logger.Error(updateErr)
		}
	})
	return nil
}

// nftablesCreateTable queues the whole table with the cached local addresses.
func (r *autoRedirect) nftablesCreateTable(nft *nftables.Conn, addresses routeAddresses) error {
	// Refuse unknown same-name tables atomically; never adopt or pre-delete them.
	table := nft.CreateTable(&nftables.Table{
		Name:   r.tableName,
		Family: nftables.TableFamilyINet,
		Flags:  nftTableFlagOwner,
	})

	err := r.nftablesCreateAddressSets(nft, table, addresses, false)
	if err != nil {
		return err
	}

	err = r.nftablesCreateLocalAddressSets(nft, table, r.localAddresses, nil)
	if err != nil {
		return E.Cause(err, "create local address sets")
	}

	err = r.nftablesCreateLoopbackAddressSets(nft, table)
	if err != nil {
		return E.Cause(err, "create loopback address sets")
	}

	err = r.nftablesCreatePreMatchChains(nft, table)
	if err != nil {
		return E.Cause(err, "create pre-match chains")
	}

	if !r.shouldSkipOutputChain() {
		outputNATPriority := nftables.ChainPriorityRef(*nftables.ChainPriorityMangle + 2)
		chainOutput := nft.AddChain(&nftables.Chain{
			Name:     "output",
			Table:    table,
			Hooknum:  nftables.ChainHookOutput,
			Priority: outputNATPriority,
			Type:     nftables.ChainTypeNAT,
		})
		if r.tunOptions.AutoRedirectMarkMode {
			err = r.nftablesCreateExcludeRules(nft, table, chainOutput)
			if err != nil {
				return E.Cause(err, "create output exclude rules")
			}
			r.nftablesCreateUnreachable(nft, table, chainOutput)
			err = r.nftablesCreateRedirect(nft, table, chainOutput)
			if err != nil {
				return E.Cause(err, "create output redirect")
			}
			if len(r.tunOptions.Inet4LoopbackAddress) > 0 || len(r.tunOptions.Inet6LoopbackAddress) > 0 {
				chainOutputRoute := nft.AddChain(&nftables.Chain{
					Name:     "output_route",
					Table:    table,
					Hooknum:  nftables.ChainHookOutput,
					Priority: outputNATPriority,
					Type:     nftables.ChainTypeRoute,
				})
				err = r.nftablesCreateLoopbackReroute(nft, table, chainOutputRoute)
				if err != nil {
					return E.Cause(err, "create output loopback reroute")
				}
			}
			chainOutputUDP := nft.AddChain(&nftables.Chain{
				Name:     "output_udp_icmp",
				Table:    table,
				Hooknum:  nftables.ChainHookOutput,
				Priority: outputNATPriority,
				Type:     nftables.ChainTypeRoute,
			})
			err = r.nftablesCreateExcludeRules(nft, table, chainOutputUDP)
			if err != nil {
				return E.Cause(err, "create output udp exclude rules")
			}
			r.nftablesCreateUnreachable(nft, table, chainOutputUDP)
			r.nftablesCreateMark(nft, table, chainOutputUDP)
		} else {
			err = r.nftablesCreateRedirect(nft, table, chainOutput, &expr.Meta{
				Key:      expr.MetaKeyOIFNAME,
				Register: 1,
			}, &expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     nftablesIfname(r.tunOptions.Name),
			})
			if err != nil {
				return E.Cause(err, "create output redirect")
			}
		}
	}

	if r.redirectServer != nil || !r.preroutingReject {
		inputPriority := nftables.ChainPriorityFilter
		if !r.preroutingReject {
			inputPriority = nftables.ChainPriorityMangle
		}
		chainInput := nft.AddChain(&nftables.Chain{
			Name:     "input",
			Table:    table,
			Hooknum:  nftables.ChainHookInput,
			Priority: inputPriority,
			Type:     nftables.ChainTypeFilter,
		})
		if r.redirectServer != nil {
			r.nftablesCreateRedirectPortReject(nft, table, chainInput, unix.IPPROTO_TCP, r.redirectPort())
			if r.redirectServer.packetConn != nil {
				r.nftablesCreateRedirectPortReject(nft, table, chainInput, unix.IPPROTO_UDP, r.redirectServer.PacketPort())
			}
		}
		if !r.preroutingReject {
			r.nftablesCreateResetReject(nft, table, chainInput)
		}
	}
	chainForward := nft.AddChain(&nftables.Chain{
		Name:     "forward",
		Table:    table,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityMangle,
		Type:     nftables.ChainTypeFilter,
	})
	if !r.preroutingReject {
		r.nftablesCreateResetReject(nft, table, chainForward)
	}
	err = r.nftablesCreateReclassifiedReset(nft, table, chainForward)
	if err != nil {
		return E.Cause(err, "create reclassified reset")
	}

	preroutingNATPriority := nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest + 2)
	preroutingRoutePriority := nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest + 3)
	chainPreRouting := nft.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    table,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: preroutingNATPriority,
		Type:     nftables.ChainTypeNAT,
	})
	err = r.nftablesCreateExcludeRules(nft, table, chainPreRouting)
	if err != nil {
		return E.Cause(err, "create prerouting exclude rules")
	}
	r.nftablesCreateUnreachable(nft, table, chainPreRouting)
	err = r.nftablesCreateRedirect(nft, table, chainPreRouting)
	if err != nil {
		return E.Cause(err, "create prerouting redirect")
	}
	if r.tunOptions.AutoRedirectMarkMode {
		r.nftablesCreateMark(nft, table, chainPreRouting)
		if len(r.tunOptions.Inet4LoopbackAddress) > 0 || len(r.tunOptions.Inet6LoopbackAddress) > 0 {
			chainPreRoutingFilter := nft.AddChain(&nftables.Chain{
				Name:     "prerouting_filter",
				Table:    table,
				Hooknum:  nftables.ChainHookPrerouting,
				Priority: preroutingNATPriority,
				Type:     nftables.ChainTypeFilter,
			})
			r.nftablesCreateResetReturn(nft, table, chainPreRoutingFilter)
			err = r.nftablesCreateLoopbackReroute(nft, table, chainPreRoutingFilter)
			if err != nil {
				return E.Cause(err, "create prerouting loopback reroute")
			}
		}
		chainPreRoutingUDP := nft.AddChain(&nftables.Chain{
			Name:     "prerouting_udp_icmp",
			Table:    table,
			Hooknum:  nftables.ChainHookPrerouting,
			Priority: preroutingRoutePriority,
			Type:     nftables.ChainTypeFilter,
		})
		ipProto := &nftables.Set{
			Table:     table,
			Anonymous: true,
			Constant:  true,
			KeyType:   nftables.TypeInetProto,
		}
		err = nft.AddSet(ipProto, []nftables.SetElement{
			{Key: []byte{unix.IPPROTO_UDP}},
			{Key: []byte{unix.IPPROTO_ICMP}},
			{Key: []byte{unix.IPPROTO_ICMPV6}},
		})
		if err != nil {
			return E.Cause(err, "add ip protocol set")
		}
		r.nftablesCreateResetReturn(nft, table, chainPreRoutingUDP)
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chainPreRoutingUDP,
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
		unreachableFamily := r.nftablesUnreachableFamily()
		if unreachableFamily != nftables.TableFamilyUnspecified {
			exprs := []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{uint8(unreachableFamily)}},
			}
			if len(r.tunOptions.ExcludeInterface) > 0 {
				excludeInterface := &nftables.Set{
					Table:        table,
					Anonymous:    true,
					Constant:     true,
					KeyType:      nftables.TypeIFName,
					KeyByteOrder: binaryutil.NativeEndian,
				}
				err = nft.AddSet(excludeInterface, common.Map(r.tunOptions.ExcludeInterface, func(it string) nftables.SetElement {
					return nftables.SetElement{Key: nftablesIfname(it)}
				}))
				if err != nil {
					return E.Cause(err, "add exclude interface set")
				}
				exprs = append(exprs,
					&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
					&expr.Lookup{
						SourceRegister: 1,
						SetID:          excludeInterface.ID,
						SetName:        excludeInterface.Name,
						Invert:         true,
					},
				)
			}
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chainPreRoutingUDP,
				Exprs: append(exprs, &expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn}),
			})
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chainPreRoutingUDP,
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
		r.nftablesAddBridgeIngressReturn(nft, table, chainPreRoutingUDP)
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chainPreRoutingUDP,
			Exprs: slices.Concat(
				[]expr.Any{
					&expr.Meta{
						Key:      expr.MetaKeyIIFNAME,
						Register: 1,
					},
					&expr.Cmp{
						Op:       expr.CmpOpNeq,
						Register: 1,
						Data:     nftablesIfname(r.tunOptions.Name),
					},
					&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
				},
				r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunOptions.AutoRedirectInputMark),
				r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark),
				[]expr.Any{&expr.Counter{}},
			),
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chainPreRoutingUDP,
			Exprs: slices.Concat(
				[]expr.Any{
					&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
				},
				r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunFlowMark),
				r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark),
				[]expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn}},
			),
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chainPreRoutingUDP,
			Exprs: slices.Concat(
				r.nftablesMarkMatch(true, expr.CmpOpNeq, r.tunOptions.AutoRedirectInputMark),
				r.nftablesMarkMatch(true, expr.CmpOpNeq, r.tunFlowMark),
				r.nftablesMarkSet(false, r.tunOptions.AutoRedirectOutputMark),
				[]expr.Any{&expr.Counter{}},
				r.nftablesMarkSet(true, r.tunOptions.AutoRedirectOutputMark),
			),
		})
	}

	return nil
}

// Setup failure closes the owner socket even when the transaction result is uncertain.
func (r *autoRedirect) commitNFTables(nft *nftables.Conn) error {
	if err := nft.Flush(); err != nil {
		return E.Cause(err, "commit exclusive owned nftables table (owner support required; no fallback)")
	}
	r.firewallSetupAttempted.Store(true)
	return nil
}

func (r *autoRedirect) updateNetworkAddresses() error {
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	if r.nftClosed || r.nftConn == nil {
		return nil
	}
	err := r.nftablesUpdateLocalAddressSet()
	if err != nil {
		err = E.Cause(err, "update local address set")
	}
	if r.tunOptions.AutoRedirectMarkMode {
		routeErr := r.updateRedirectRoutes()
		if routeErr != nil {
			routeErr = E.Cause(routeErr, "update redirect routes")
		}
		err = E.Errors(err, routeErr)
	}
	return err
}

func (r *autoRedirect) nftablesUpdateLocalAddressSet() error {
	err := r.interfaceFinder.Update()
	if err != nil {
		return E.Cause(err, "update interfaces")
	}
	newLocalAddresses := common.FlatMap(r.interfaceFinder.Interfaces(), func(it control.Interface) []netip.Prefix {
		return common.Filter(it.Addresses, func(prefix netip.Prefix) bool {
			return it.Name == "lo" || prefix.Addr().IsGlobalUnicast() || (!r.fibAddrType && prefix.Addr().IsLinkLocalUnicast())
		})
	})
	if slices.Equal(newLocalAddresses, r.localAddresses) {
		return nil
	}
	if r.logger != nil {
		r.logger.Debug("updating local address set to [", strings.Join(common.Map(newLocalAddresses, func(it netip.Prefix) string {
			return it.String()
		}), ", ")+"]")
	}
	// Called under nftAccess; never reopen after CloseLasting (which would
	// silently switch the dependency back to transient sockets).
	nft := r.nftConn
	if r.nftClosed || nft == nil {
		return E.New("nftables owner is closed")
	}
	table, err := nft.ListTableOfFamily(r.tableName, nftables.TableFamilyINet)
	if err != nil {
		return E.Cause(err, "list nftables table")
	}
	err = r.nftablesCreateLocalAddressSets(nft, table, newLocalAddresses, r.localAddresses)
	if err == nil {
		err = r.commitNFTablesLocalAddresses(nft, newLocalAddresses)
	}
	if err != nil {
		return r.stopNFTablesOwnerLocked(E.Cause(err, "update local address sets"))
	}
	return nil
}

// Publish the cache only after the kernel transaction is acknowledged. A
// failure must leave the same address change eligible for the next update.
func (r *autoRedirect) commitNFTablesLocalAddresses(nft *nftables.Conn, addresses []netip.Prefix) error {
	if err := nft.Flush(); err != nil {
		return err
	}
	r.localAddresses = addresses
	return nil
}

func (r *autoRedirect) nftablesUpdateRouteAddressSet(addresses routeAddresses) error {
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	nft := r.nftConn
	if r.nftClosed || nft == nil {
		return nil
	}
	table, err := nft.ListTableOfFamily(r.tableName, nftables.TableFamilyINet)
	if err != nil {
		return E.Cause(err, "list nftables table")
	}
	err = r.nftablesCreateAddressSets(nft, table, addresses, true)
	if err == nil {
		err = nft.Flush()
	}
	if err != nil {
		return r.stopNFTablesOwnerLocked(E.Cause(err, "update route address sets"))
	}
	return nil
}

// nftablesReplaceTable swaps the table in one transaction, so packets never
// see it missing; a rejected transaction leaves the previous table in place.
// A table that fails to assemble stops the owner, and the previous table goes
// with its socket.
func (r *autoRedirect) nftablesReplaceTable(addresses routeAddresses) error {
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	nft := r.nftConn
	if r.nftClosed || nft == nil {
		return E.New("nftables owner is closed")
	}
	nft.DelTable(&nftables.Table{Name: r.tableName, Family: nftables.TableFamilyINet})
	err := r.nftablesCreateTable(nft, addresses)
	if err != nil {
		return r.stopNFTablesOwnerLocked(E.Cause(err, "replace nftables table"))
	}
	return nft.Flush()
}

// nftablesReclassify forgets the recorded neighbors that the current options
// no longer classify as recorded, online or not, and those whose address a
// neighbor of another MAC, or on another link in linkNames, now holds; it
// then records the joined neighbors,
// on their link in linkNames, with the UDP flow keys of their flows, and the
// left neighbors, and rewrites the reclassified sets when the records change.
func (r *autoRedirect) nftablesReclassify(neighbors []netlink.Neigh, linkNames map[int]string, joined, left []netlink.Neigh, flows []*netlink.ConntrackFlow, returning map[string]reclassifiedNeighbor) error {
	r.nftAccess.Lock()
	defer r.nftAccess.Unlock()
	changed := len(joined)+len(left)+len(returning) > 0
	forget := func(recorded map[string]reclassifiedNeighbor, redirected bool) {
		for address, neighbor := range recorded {
			moved := slices.ContainsFunc(neighbors, func(it netlink.Neigh) bool {
				return len(it.HardwareAddr) > 0 && it.IP.Equal(net.IP(address)) && (!bytes.Equal(it.HardwareAddr, neighbor.mac) || linkNames[it.LinkIndex] != neighbor.link)
			})
			if moved || redirects(r.tunOptions, neighbor.link, neighbor.mac) != redirected {
				delete(recorded, address)
				changed = true
			}
		}
	}
	forget(r.joinedAddresses, true)
	forget(r.leftAddresses, false)
	if !changed {
		return nil
	}
	nft := r.nftConn
	if r.nftClosed || nft == nil {
		return E.New("nftables owner is closed")
	}
	if r.joinedAddresses == nil {
		r.joinedAddresses, r.leftAddresses = make(map[string]reclassifiedNeighbor), make(map[string]reclassifiedNeighbor)
	}
	maps.Copy(r.joinedAddresses, returning)
	for _, neighbor := range joined {
		r.joinedAddresses[string(neighbor.IP.To16())] = reclassifiedNeighbor{link: linkNames[neighbor.LinkIndex], mac: neighbor.HardwareAddr, flowKeys: joinedFlowKeys(flows, neighbor.IP)}
	}
	for _, neighbor := range left {
		r.leftAddresses[string(neighbor.IP.To16())] = reclassifiedNeighbor{link: linkNames[neighbor.LinkIndex], mac: neighbor.HardwareAddr}
	}
	table := &nftables.Table{Name: r.tableName, Family: nftables.TableFamilyINet}
	for _, family := range []nftables.TableFamily{nftables.TableFamilyIPv4, nftables.TableFamilyIPv6} {
		if family == nftables.TableFamilyIPv4 && !r.enableIPv4 || family == nftables.TableFamilyIPv6 && !r.enableIPv6 {
			continue
		}
		joinedAddresses, joinedFlows, leftAddresses := nftablesReclassifiedSets(table, family)
		elements := r.nftablesReclassifiedElements(family)
		for i, set := range []*nftables.Set{joinedAddresses, joinedFlows, leftAddresses} {
			nft.FlushSet(set)
			if len(elements[i]) > 0 {
				err := nft.SetAddElements(set, elements[i])
				if err != nil {
					return err
				}
			}
		}
	}
	return nft.Flush()
}

// nftablesReclassifiedElements returns the recorded elements of the
// reclassified sets of family, in the order of nftablesReclassifiedSets, of
// the records the current options bear out: rules replaced for new options
// write them before ResetReclassified forgets the others.
func (r *autoRedirect) nftablesReclassifiedElements(family nftables.TableFamily) (elements [3][]nftables.SetElement) {
	var joined, left []net.IP
	for address, neighbor := range r.joinedAddresses {
		if !redirects(r.tunOptions, neighbor.link, neighbor.mac) {
			continue
		}
		if !neighbor.udpOnly {
			joined = append(joined, net.IP(address))
		}
		if (net.IP(address).To4() != nil) == (family == nftables.TableFamilyIPv4) {
			elements[1] = append(elements[1], common.Map(neighbor.flowKeys, func(key []byte) nftables.SetElement { return nftables.SetElement{Key: key} })...)
		}
	}
	for address, neighbor := range r.leftAddresses {
		if redirects(r.tunOptions, neighbor.link, neighbor.mac) {
			continue
		}
		left = append(left, net.IP(address))
	}
	elements[0], elements[2] = nftablesAddressElements(joined, family), nftablesAddressElements(left, family)
	return
}

// nftablesAddressElements returns the addresses of family as set elements.
func nftablesAddressElements(addresses []net.IP, family nftables.TableFamily) (elements []nftables.SetElement) {
	for _, address := range addresses {
		if address4 := address.To4(); family == nftables.TableFamilyIPv4 && address4 != nil {
			elements = append(elements, nftables.SetElement{Key: address4})
		} else if family == nftables.TableFamilyIPv6 && address4 == nil {
			elements = append(elements, nftables.SetElement{Key: address.To16()})
		}
	}
	return
}

func (r *autoRedirect) stopNFTablesOwnerLocked(err error) error {
	// The dependency cannot discard a partially assembled batch.
	nft := r.nftConn
	r.nftClosed = true
	r.nftConn = nil
	return E.Errors(E.Cause(err, "nftables owner stopped"), nft.CloseLasting())
}

func (r *autoRedirect) cleanupNFTables() error {
	r.nftAccess.Lock()
	r.nftClosed = true
	nft := r.nftConn
	r.nftConn = nil
	r.joinedAddresses, r.leftAddresses = nil, nil
	var cleanupErr error
	if nft != nil {
		cleanupErr = r.configureOpenWRTFirewall4(nft, true)
		// No name-based DelTable: closing only our owner socket relinquishes
		// its tables, including partially committed setup transactions.
		cleanupErr = E.Errors(cleanupErr, nft.CloseLasting())
	} else if r.fw4RulesPath != "" {
		cleanupErr = E.New("fw4 cleanup remains pending after nftables owner closed")
	}
	r.nftAccess.Unlock()
	if r.tunOptions.NetNs == "" {
		cleanupErr = E.Errors(cleanupErr, r.configureDockerFirewall(true))
	}
	return cleanupErr
}

func (r *autoRedirect) nftablesCreatePreMatchChains(nft *nftables.Conn, table *nftables.Table) error {
	// Every nat chain of a hook is evaluated from the single nat hook netfilter registers at
	// NF_IP_PRI_NAT_DST, whatever priority the chain itself declares, so a chain that must see the
	// original destination has to sit below that priority rather than below the redirect chain.
	chainPreroutingPreMatch := nft.AddChain(&nftables.Chain{
		Name:     "prerouting_prematch",
		Table:    table,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest - 1),
		Type:     nftables.ChainTypeFilter,
	})
	err := r.nftablesAddPreMatchRules(nft, table, chainPreroutingPreMatch, true)
	if err != nil {
		return err
	}

	if r.tunOptions.AutoRedirectMarkMode && !r.shouldSkipOutputChain() {
		chainOutputPreMatch := nft.AddChain(&nftables.Chain{
			Name:     "output_prematch",
			Table:    table,
			Hooknum:  nftables.ChainHookOutput,
			Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityMangle + 1),
			Type:     nftables.ChainTypeRoute,
		})
		err = r.nftablesAddPreMatchRules(nft, table, chainOutputPreMatch, false)
		if err != nil {
			return err
		}
	}

	return nil
}

func (r *autoRedirect) nftablesAddPreMatchRules(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain, isPrerouting bool) error {
	if isPrerouting {
		if r.tunOptions.AutoRedirectMarkMode {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: slices.Concat(
					[]expr.Any{
						&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(r.tunOptions.Name)},
						&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
						&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
						&expr.Counter{},
					},
					r.nftablesMarkSet(true, r.tunFlowMark),
				),
			})
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(r.tunOptions.Name)},
				&expr.Verdict{Kind: expr.VerdictReturn},
			},
		})
		r.nftablesAddBridgeIngressReturn(nft, table, chain)
	} else {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(
				[]expr.Any{
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{unix.IPPROTO_ICMP}},
					&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}},
					&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
				},
				r.nftablesMarkMatch(true, expr.CmpOpEq, r.tunFlowMark),
				r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark),
				[]expr.Any{&expr.Counter{}},
			),
		})
	}
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{1}},
			&expr.Verdict{Kind: expr.VerdictReturn},
		},
	})
	if !isPrerouting {
		// Local sockets bound to a device address, such as flows routed into the
		// device before this table existed, belong to the stack: mark them back
		// into it instead of leaking them or redirecting them mid-stream.
		for _, address := range slices.Concat(r.tunOptions.Inet4Address, r.tunOptions.Inet6Address) {
			nft.AddRule(&nftables.Rule{
				Table: table,
				Chain: chain,
				Exprs: slices.Concat(
					nftablesSourceAddress(address.Addr()),
					r.nftablesMarkSet(false, r.tunOptions.AutoRedirectInputMark),
				),
			})
		}
	}
	for _, mark := range []uint32{r.tunOptions.AutoRedirectOutputMark, r.tunOptions.AutoRedirectInputMark} {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(
				r.nftablesMarkMatch(false, expr.CmpOpEq, mark),
				r.nftablesMarkSet(true, mark),
			),
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: append(
				r.nftablesMarkMatch(false, expr.CmpOpEq, mark),
				&expr.Counter{},
				&expr.Verdict{Kind: expr.VerdictReturn},
			),
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(
				r.nftablesMarkMatch(true, expr.CmpOpEq, mark),
				r.nftablesMarkSet(false, mark),
				[]expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn}},
			),
		})
	}

	if r.enableIPv4 != r.enableIPv6 {
		disabledFamily := nftables.TableFamilyIPv6
		if r.enableIPv6 {
			disabledFamily = nftables.TableFamilyIPv4
		}
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{uint8(disabledFamily)}},
				&expr.Verdict{Kind: expr.VerdictReturn},
			},
		})
	}

	preMatchProtocols := &nftables.Set{
		Table:     table,
		Anonymous: true,
		Constant:  true,
		KeyType:   nftables.TypeInetProto,
	}
	preMatchProtocolElements := []nftables.SetElement{{Key: []byte{unix.IPPROTO_TCP}}}
	if r.tunOptions.AutoRedirectMarkMode {
		preMatchProtocolElements = append(preMatchProtocolElements,
			nftables.SetElement{Key: []byte{unix.IPPROTO_UDP}},
			nftables.SetElement{Key: []byte{unix.IPPROTO_ICMP}},
			nftables.SetElement{Key: []byte{unix.IPPROTO_ICMPV6}},
		)
	}
	err := nft.AddSet(preMatchProtocols, preMatchProtocolElements)
	if err != nil {
		return E.Cause(err, "add pre-match protocol set")
	}
	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Lookup{
				SourceRegister: 1,
				SetID:          preMatchProtocols.ID,
				SetName:        preMatchProtocols.Name,
				Invert:         true,
			},
			&expr.Verdict{Kind: expr.VerdictReturn},
		},
	})

	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW | expr.CtStateBitRELATED),
				Xor:            make([]byte, 4),
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: make([]byte, 4)},
			&expr.Verdict{Kind: expr.VerdictReturn},
		},
	})
	if !isPrerouting {
		// A local TCP flow first seen without SYN was established before this
		// table and has no redirected peer: keep it on its original path.
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: slices.Concat(
				[]expr.Any{
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
					&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 13, Len: 1},
					&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x02}, Xor: []byte{0}},
					&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{0}},
				},
				r.nftablesMarkSet(false, r.tunOptions.AutoRedirectOutputMark),
				r.nftablesMarkSet(true, r.tunOptions.AutoRedirectOutputMark),
				[]expr.Any{&expr.Counter{}, &expr.Verdict{Kind: expr.VerdictReturn}},
			),
		})
	}

	if !isPrerouting || r.preroutingReject {
		r.nftablesCreateTCPReset(nft, table, chain)
	}

	err = r.nftablesCreateExcludeRules(nft, table, chain)
	if err != nil {
		return err
	}

	queueExpression := func() *expr.Queue {
		return &expr.Queue{
			Num:  r.effectiveNFQueue(),
			Flag: expr.QueueFlagBypass,
		}
	}

	nft.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Counter{},
			queueExpression(),
		},
	})

	if r.tunOptions.AutoRedirectMarkMode {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
				&expr.Counter{},
				queueExpression(),
			},
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMP}},
				&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(header.ICMPv4Echo), 0}},
				&expr.Counter{},
				queueExpression(),
			},
		})
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}},
				&expr.Payload{OperationType: expr.PayloadLoad, DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 2},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{byte(header.ICMPv6EchoRequest), 0}},
				&expr.Counter{},
				queueExpression(),
			},
		})
	}
	return nil
}

func (r *autoRedirect) nftablesAddBridgeIngressReturn(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	for _, name := range r.tunOptions.BridgeInterface {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: nftablesIfname(name)},
				&expr.Verdict{Kind: expr.VerdictReturn},
			},
		})
	}
}

func (r *autoRedirect) nftablesProbe(chainType nftables.ChainType, exprs ...expr.Any) error {
	nft, err := nftables.New()
	if err != nil {
		return err
	}
	defer nft.CloseLasting()
	probeTable := &nftables.Table{
		Name:   r.tableName + "_probe",
		Family: nftables.TableFamilyINet,
	}
	nft.AddTable(probeTable)
	nft.DelTable(probeTable)
	table := nft.AddTable(probeTable)
	chain := nft.AddChain(&nftables.Chain{
		Name:     "prerouting",
		Table:    table,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityFilter,
		Type:     chainType,
	})
	if len(exprs) > 0 {
		nft.AddRule(&nftables.Rule{
			Table: table,
			Chain: chain,
			Exprs: append([]expr.Any{
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{uint8(nftables.TableFamilyIPv4)}},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{uint8(nftables.TableFamilyIPv6)}},
			}, exprs...),
		})
	}
	err = nft.Flush()
	if err != nil {
		return err
	}
	nft.DelTable(table)
	return nft.Flush()
}

// HoldNATHooks keeps established redirected flows translated while the
// auto-redirect table is rebuilt or removed: conntrack applies their NAT only
// while some nat chain and some conntrack user exist in the namespace.
func HoldNATHooks(tableName string) (func() error, error) {
	// The nat chain keeps the NAT hooks; the ct expression keeps the conntrack
	// hooks, which the removed redirect rules held.
	return holdConntrackHooks(tableName, &nftables.Chain{Name: "output", Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityNATDest, Type: nftables.ChainTypeNAT})
}

// HoldConntrack keeps conntrack tracking the flows the host forwards while no
// auto-redirect table does, so that one started later finds the LAN clients
// among their sources. Its filter chain only reads the state of each packet
// and leaves the verdict to the other tables.
func HoldConntrack(tableName string) (func() error, error) {
	return holdConntrackHooks(tableName, &nftables.Chain{Name: "forward", Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Type: nftables.ChainTypeFilter})
}

var openHoldNFTables = func() (*nftables.Conn, error) { return nftables.New(nftables.AsLasting()) }

// holdConntrackHooks adds an owned table holding chain with a ct expression,
// a conntrack user, until the returned function releases it.
func holdConntrackHooks(tableName string, chain *nftables.Chain) (func() error, error) {
	nft, err := openHoldNFTables()
	if err != nil {
		return nil, err
	}
	table := nft.AddTable(&nftables.Table{Name: tableName, Family: nftables.TableFamilyINet, Flags: nftTableFlagOwner})
	chain.Table = table
	nft.AddChain(chain)
	nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{&expr.Ct{Key: expr.CtKeySTATE, Register: 1}, &expr.Counter{}}})
	err = nft.Flush()
	if err != nil {
		return nil, E.Errors(err, nft.CloseLasting())
	}
	return nft.CloseLasting, nil
}

//go:build linux && !android

package dialer

import (
	"encoding/binary"
	"slices"
	"syscall"

	"github.com/sagernet/netlink/nl"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/jsimonetti/rtnetlink"
	"golang.org/x/sys/unix"
)

// Multicast normally skips interface binding. With TUN auto-routing the
// forwarded socket can then send its own packets back into the TUN.
func (d *DefaultDialer) multicastControl(group M.Socksaddr, base control.Func) control.Func {
	if !group.Addr.Is4() || !group.Addr.IsMulticast() || d.netns != "" ||
		d.networkManager == nil || !d.networkManager.AutoDetectInterface() {
		return nil
	}
	monitor := d.networkManager.InterfaceMonitor()
	multicast, ok := monitor.(tun.MulticastInterfaceMonitor)
	if !ok {
		return nil
	}
	own := multicast.MulticastInterfaces()
	if len(own) == 0 {
		return nil
	}
	return func(network, address string, conn syscall.RawConn) error {
		if d.bindInterface != "" {
			if slices.Contains(own, d.bindInterface) {
				return tun.ErrNoRoute
			}
			// Apply the explicit binding even for connected UDP.
			return base(network, "", conn)
		}
		if err := base(network, address, conn); err != nil {
			return err
		}
		finder := d.networkManager.InterfaceFinder()
		local := M.ParseSocksaddr(d.udpAddr4)
		index, err := multicastRouteIndex(conn, local, group)
		if err != nil {
			return err
		}
		selected, err := finder.ByIndex(index)
		if err != nil || !slices.Contains(own, selected.Name) {
			return err
		}
		if local.Addr.Is4() && !local.Addr.IsUnspecified() {
			return tun.ErrNoRoute
		}
		egress := monitor.DefaultInterface()
		if egress == nil || slices.Contains(own, egress.Name) {
			return tun.ErrNoRoute
		}
		return control.BindToInterface0(finder, conn, network, "", egress.Name, egress.Index, false)
	}
}

// RouteGetWithOptions lacks mark and port selectors. Match the actual UDP
// route before overriding anything, including a dedicated multicast route.
func multicastRouteIndex(conn syscall.RawConn, local, group M.Socksaddr) (int, error) {
	mark, err := control.Raw0(conn, func(fd uintptr) (int, error) {
		return unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	})
	if err != nil {
		return 0, err
	}
	request := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_REQUEST)
	msg := &nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Dst_len: 32}}
	request.AddData(msg)
	request.AddData(nl.NewRtAttr(unix.RTA_DST, group.Addr.AsSlice()))
	request.AddData(nl.NewRtAttr(unix.RTA_MARK, nl.Uint32Attr(uint32(mark))))
	request.AddData(nl.NewRtAttr(unix.RTA_IP_PROTO, []byte{unix.IPPROTO_UDP}))
	request.AddData(nl.NewRtAttr(unix.RTA_DPORT, binary.BigEndian.AppendUint16(nil, group.Port)))
	if local.Addr.Is4() && !local.Addr.IsUnspecified() {
		msg.Src_len = 32
		request.AddData(nl.NewRtAttr(unix.RTA_SRC, local.Addr.AsSlice()))
	}
	if local.Port != 0 {
		request.AddData(nl.NewRtAttr(unix.RTA_SPORT, binary.BigEndian.AppendUint16(nil, local.Port)))
	}
	replies, err := request.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil {
		return 0, err
	}
	if len(replies) == 0 {
		return 0, tun.ErrNoRoute
	}
	var route rtnetlink.RouteMessage
	if err := route.UnmarshalBinary(replies[0]); err != nil {
		return 0, err
	}
	return int(route.Attributes.OutIface), nil
}

//go:build darwin

package tun

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

type darwinScopedDefaults struct {
	sync.Mutex
	owned    [2]bool
	closed   bool
	done     chan struct{}
	closeErr error
}

// A protocol mark plus custody from a successful add distinguishes our direct
// default from a replacement on the same live utun.
const scopedDefaultMark = unix.RTF_PROTO1

// SetScopedDefaultRoutes controls the direct defaults for sockets bound to
// this externally configured TUN. An existing route confers no ownership.
func (t *NativeTun) SetScopedDefaultRoutes(enabled, ipv6 bool) error {
	if !t.options.EXP_ExternalConfiguration {
		return errors.New("scoped defaults require an externally configured utun")
	}
	state := &t.scopedDefaults
	state.Lock()
	defer state.Unlock()
	if state.closed {
		return net.ErrClosed
	}
	if !enabled {
		return errors.Join(t.removeScopedDefault(1), t.removeScopedDefault(0))
	}
	if !ipv6 {
		if err := t.removeScopedDefault(1); err != nil {
			return err
		}
	}
	addedV4, err := t.ensureScopedDefault(0)
	if err != nil {
		return fmt.Errorf("confirm IPv4 scoped Tailscale default: %w", err)
	}
	if ipv6 {
		if _, err := t.ensureScopedDefault(1); err != nil {
			addErr := fmt.Errorf("confirm IPv6 scoped Tailscale default: %w", err)
			if addedV4 {
				return errors.Join(addErr, t.removeScopedDefault(0))
			}
			return addErr
		}
	}
	return nil
}

func (t *NativeTun) ensureScopedDefault(family int) (bool, error) {
	iface, err := t.scopedDefaultInterface()
	if err != nil {
		return false, err
	}
	ipv6 := family == 1
	if t.scopedDefaults.owned[family] {
		present, err := scopedDefaultPresent(iface.Index, ipv6)
		if err != nil || present {
			return false, err
		}
		t.scopedDefaults.owned[family] = false
	}
	if err := writeRouteMessage(scopedDefaultMessage(iface, ipv6, true)); err != nil {
		return false, err
	}
	t.scopedDefaults.owned[family] = true
	present, err := scopedDefaultPresent(iface.Index, ipv6)
	if err != nil {
		return false, err
	}
	if !present {
		return false, errors.New("owned route was not present in the kernel readback")
	}
	return true, nil
}

func (t *NativeTun) removeScopedDefault(family int) error {
	if !t.scopedDefaults.owned[family] {
		return nil
	}
	ipv6 := family == 1
	iface, err := t.scopedDefaultInterface()
	if err != nil {
		return err
	}
	present, err := scopedDefaultPresent(iface.Index, ipv6)
	if err != nil {
		return err
	}
	if present {
		err = writeRouteMessage(scopedDefaultMessage(iface, ipv6, false))
		if err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("remove IPv%d scoped Tailscale default: %w", 4+family*2, err)
		}
	}
	t.scopedDefaults.owned[family] = false
	return nil
}

// ScopedDefaultRoutesRetirement identifies this exact route writer. Its result
// is available after the channel closes.
func (t *NativeTun) ScopedDefaultRoutesRetirement() (<-chan struct{}, func() error) {
	state := &t.scopedDefaults
	state.Lock()
	defer state.Unlock()
	if state.done == nil {
		state.done = make(chan struct{})
		if state.closed {
			close(state.done)
		}
	}
	return state.done, func() error { return state.closeErr }
}

func (t *NativeTun) closeExternallyConfigured() error {
	state := &t.scopedDefaults
	state.Lock()
	defer state.Unlock()
	if state.closed {
		return nil
	}
	state.closed = true
	// tsnet may reach the device before the endpoint scope finishes. Remove
	// entries while the control socket still pins this exact utun instance.
	routeErr := errors.Join(t.removeScopedDefault(1), t.removeScopedDefault(0))
	t.stopFd.Stop()
	state.closeErr = errors.Join(routeErr, t.tunFile.Close())
	t.closePollers()
	t.stopFd.Close()
	if state.done != nil {
		close(state.done)
	}
	return state.closeErr
}

// The route lock excludes Close while the control socket supplies the name
// and the routing socket completes the operation at that device's index.
func (t *NativeTun) scopedDefaultInterface() (*net.Interface, error) {
	name, err := t.Name()
	if err != nil {
		return nil, err
	}
	return net.InterfaceByName(name)
}

func scopedDefaultPresent(index int, ipv6 bool) (bool, error) {
	family := unix.AF_INET
	if ipv6 {
		family = unix.AF_INET6
	}
	const ribType = route.RIBType(syscall.NET_RT_FLAGS)
	rib, err := route.FetchRIB(family, ribType, scopedDefaultMark)
	if err != nil {
		return false, err
	}
	messages, err := route.ParseRIB(ribType, rib)
	if err != nil {
		return false, err
	}
	const expected = unix.RTF_IFSCOPE | scopedDefaultMark
	const flags = expected | unix.RTF_HOST | unix.RTF_GATEWAY
	for _, message := range messages {
		entry, ok := message.(*route.RouteMessage)
		if !ok || entry.Index != index || entry.Flags&flags != expected || len(entry.Addrs) <= syscall.RTAX_NETMASK {
			continue
		}
		gateway, ok := entry.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
		mask := entry.Addrs[syscall.RTAX_NETMASK]
		if ok && gateway.Index == index && unspecifiedRouteAddress(entry.Addrs[syscall.RTAX_DST]) &&
			(mask == nil || unspecifiedRouteAddress(mask)) {
			return true, nil
		}
	}
	return false, nil
}

func unspecifiedRouteAddress(addr route.Addr) bool {
	switch address := addr.(type) {
	case *route.Inet4Addr:
		return address.IP == [4]byte{}
	case *route.Inet6Addr:
		return address.IP == [16]byte{}
	default:
		return false
	}
}

func scopedDefaultMessage(iface *net.Interface, ipv6, add bool) *route.RouteMessage {
	var zero route.Addr = &route.Inet4Addr{}
	if ipv6 {
		zero = &route.Inet6Addr{}
	}
	message := &route.RouteMessage{
		Type:    unix.RTM_DELETE,
		Version: unix.RTM_VERSION,
		Flags:   unix.RTF_UP | unix.RTF_STATIC | unix.RTF_IFSCOPE | scopedDefaultMark,
		Index:   iface.Index,
		Seq:     1,
		Addrs: []route.Addr{
			syscall.RTAX_DST:     zero,
			syscall.RTAX_GATEWAY: &route.LinkAddr{Index: iface.Index, Name: iface.Name},
			syscall.RTAX_NETMASK: zero,
		},
	}
	if add {
		message.Type = unix.RTM_ADD
	}
	return message
}

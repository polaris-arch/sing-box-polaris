package tun

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRouteMessageKeepsInterfaceScope(t *testing.T) {
	destination := netip.MustParsePrefix("198.18.0.0/16")
	gateway := netip.MustParseAddr("198.18.0.1")
	for _, rtmType := range []int{unix.RTM_ADD, unix.RTM_DELETE} {
		message := newRouteMessage(rtmType, 7, destination, gateway)
		if message.Flags&unix.RTF_IFSCOPE == 0 || message.Index != 7 {
			t.Fatalf("type %d: flags %#x index %d, want RTF_IFSCOPE on index 7", rtmType, message.Flags, message.Index)
		}
	}
	message := newRouteMessage(unix.RTM_DELETE, 0, destination, gateway)
	if message.Flags&unix.RTF_IFSCOPE != 0 || message.Index != 0 {
		t.Fatalf("unscoped delete: flags %#x index %d", message.Flags, message.Index)
	}
}

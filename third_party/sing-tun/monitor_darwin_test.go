package tun

import (
	"os"
	"testing"

	"github.com/sagernet/sing/common/logger"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestNetworkUpdateMonitorRouteMessages(t *testing.T) {
	for name, test := range map[string]struct {
		messageType int
		emits       bool
	}{
		"add":    {unix.RTM_ADD, true},
		"delete": {unix.RTM_DELETE, true},
		"change": {unix.RTM_CHANGE, true},
		"miss":   {unix.RTM_MISS, false},
		"get":    {unix.RTM_GET, false},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := (&route.RouteMessage{
				Version: unix.RTM_VERSION,
				Type:    test.messageType,
				Addrs:   []route.Addr{&route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{192, 0, 2, 1}}},
			}).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			if _, err = writer.Write(data); err != nil {
				t.Fatal(err)
			}
			emitted := false
			monitor := &networkUpdateMonitor{done: make(chan struct{}), logger: logger.NOP()}
			monitor.RegisterCallback(func() { emitted = true })
			monitor.loopUpdate1(reader)
			if emitted != test.emits {
				t.Fatalf("emitted = %v, want %v", emitted, test.emits)
			}
		})
	}
}

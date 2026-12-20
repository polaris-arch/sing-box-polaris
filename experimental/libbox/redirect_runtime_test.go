//go:build linux

package libbox

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
)

type classificationOwnership struct{ releases atomic.Int32 }

func (*classificationOwnership) Retain() (tun.FlowOwnership, error) {
	panic("classification cannot retain a flow")
}

func (*classificationOwnership) BindContext(context.Context) context.Context {
	panic("classification cannot hand off a context")
}

func (*classificationOwnership) RetainPort(tun.Port) (tun.PortOwnership, error) {
	panic("classification cannot retain a port")
}
func (o *classificationOwnership) Release() { o.releases.Add(1) }

type classificationHandler struct {
	tun.AutoRedirectHandler
	action tun.FlowAction
	owner  *classificationOwnership
	calls  atomic.Int32
}

func (h *classificationHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) tun.FlowVerdict {
	h.calls.Add(1)
	return tun.FlowVerdict{Action: h.action, Ownership: h.owner, NewTracker: func() tun.FlowTracker { panic("classification cannot create a tracker") }}
}

func newClassificationClient(t *testing.T, handler *classificationHandler) *judgeFlowClient {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	if err := clientConn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	server := newJudgeFlowServer(serverConn, handler)
	client := newJudgeFlowClient(clientConn)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client
}

func TestAutoRedirectClassificationReleasesEveryVerdict(t *testing.T) {
	source := netip.MustParseAddrPort("192.0.2.1:10000")
	destination := netip.MustParseAddrPort("192.0.2.2:53")
	for _, action := range []tun.FlowAction{tun.ActionAccept, tun.ActionFlow, tun.ActionReject, tun.ActionDrop, tun.ActionBypass, tun.ActionHijackDNS} {
		owner := &classificationOwnership{}
		handler := &classificationHandler{action: action, owner: owner}
		client := newClassificationClient(t, handler)
		got, err := client.JudgeFlow(17, source, destination, nil)
		if calls, releases := handler.calls.Load(), owner.releases.Load(); err != nil || got != action || calls != 1 || releases != 1 {
			t.Fatalf("action %d: scalar=%d calls=%d releases=%d err=%v", action, got, calls, releases, err)
		}
	}
}

func TestAutoRedirectInvalidAddressDoesNotAcquireVerdict(t *testing.T) {
	handler := &classificationHandler{owner: &classificationOwnership{}}
	client := newClassificationClient(t, handler)
	valid := netip.MustParseAddrPort("192.0.2.1:53")
	for _, addresses := range [][2]netip.AddrPort{{{}, valid}, {valid, {}}} {
		if _, err := client.JudgeFlow(17, addresses[0], addresses[1], nil); err == nil {
			t.Fatal("invalid address accepted")
		}
	}
	if handler.calls.Load() != 0 || handler.owner.releases.Load() != 0 {
		t.Fatal("parse failure admitted a graph")
	}
}

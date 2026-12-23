package tun

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// These vendor fixtures exercise the actual dispatcher/storage code through the
// adapter contract. Cross-graph owner correctness is tested in runtimegraph;
// this deliberately has no production reference-count implementation.
type ownershipFixture struct {
	access sync.Mutex
	refs int
	retired bool
	retiring chan struct{}
	physicalRetiring <-chan struct{}
	closed chan struct{}
	port Port
}
type flowFixtureHandle struct { fixture *ownershipFixture; released bool }
type portFixtureHandle struct { fixture *ownershipFixture; released bool; physical <-chan struct{} }
type ownershipContextKey struct{}

func newOwnershipFixture() *ownershipFixture {
	return &ownershipFixture{retiring: make(chan struct{}), closed: make(chan struct{})}
}
func (f *ownershipFixture) flow() FlowOwnership {
	f.access.Lock(); defer f.access.Unlock()
	f.refs++
	return &flowFixtureHandle{fixture: f}
}
func (f *ownershipFixture) count() int { f.access.Lock(); defer f.access.Unlock(); return f.refs }
func (f *ownershipFixture) retire() {
	f.access.Lock(); defer f.access.Unlock()
	if !f.retired { f.retired = true; close(f.retiring); if f.refs == 0 { close(f.closed) } }
}
func (h *flowFixtureHandle) Retain() (FlowOwnership, error) {
	f := h.fixture; f.access.Lock(); defer f.access.Unlock()
	if h.released || f.refs == 0 { return nil, errFlowOwnershipClosed }
	f.refs++; return &flowFixtureHandle{fixture:f}, nil
}
func (h *flowFixtureHandle) BindContext(ctx context.Context) context.Context { return context.WithValue(ctx, ownershipContextKey{}, h) }
func (h *flowFixtureHandle) RetainPort(port Port) (PortOwnership, error) {
	f := h.fixture; f.access.Lock(); defer f.access.Unlock()
	if h.released || f.refs == 0 || port != f.port { return nil, errFlowOwnershipClosed }
	f.refs++; return &portFixtureHandle{fixture:f, physical:f.physicalRetiring}, nil
}
func (h *flowFixtureHandle) Release() {
	f:=h.fixture; f.access.Lock(); defer f.access.Unlock()
	if h.released { return }; h.released=true; f.refs--
	if f.refs == 0 && f.retired { close(f.closed) }
}
func (h *portFixtureHandle) Retain() (PortOwnership, error) {
	f:=h.fixture; f.access.Lock(); defer f.access.Unlock()
	if h.released || f.refs == 0 { return nil, errFlowOwnershipClosed }
	// Mirror the adapter: a port retired with its physical device admits no new use.
	select { case <-h.physical: return nil, errFlowOwnershipClosed; default: }
	f.refs++; return &portFixtureHandle{fixture:f, physical:h.physical}, nil
}
func (h *portFixtureHandle) Retiring() <-chan struct{} { return h.fixture.retiring }

func (h *portFixtureHandle) PhysicalRetiring() <-chan struct{} {
	return h.physical
}
func (h *portFixtureHandle) Release() {
	f:=h.fixture; f.access.Lock(); defer f.access.Unlock()
	if h.released { return }; h.released=true; f.refs--
	if f.refs == 0 && f.retired { close(f.closed) }
}

type ownershipHandler struct { Handler; judge func() FlowVerdict }
func (h *ownershipHandler) JudgeFlow(uint8, netip.AddrPort, netip.AddrPort, []byte) FlowVerdict { return h.judge() }
type ownershipWriteback struct { headroom func() int; write func([][]byte) error }
func (w *ownershipWriteback) ReturnHeadroom() int { if w.headroom != nil { return w.headroom() }; return 0 }
func (w *ownershipWriteback) WriteReturnPackets(p [][]byte) error { if w.write != nil { return w.write(p) }; return nil }

type ownershipPort struct {
	fixture *ownershipFixture
	access sync.Mutex
	returns []Return
	address netip.Addr
	mtu uint32
	attach func(Return) error
	detach func(Return) error
	write func([][]byte) error
}
func (p *ownershipPort) live() { if p.fixture != nil && p.fixture.count() <= 0 { panic("Port used after ownership release") } }
func (p *ownershipPort) PortAddresses() (netip.Addr, netip.Addr) { p.live(); return p.address, netip.IPv6Unspecified() }
func (p *ownershipPort) PortMTU() uint32 { p.live(); return p.mtu }
func (p *ownershipPort) AttachReturn(r Return) error {
	p.live(); p.access.Lock(); p.returns=append(p.returns,r); p.access.Unlock()
	if p.attach != nil { return p.attach(r) }; return nil
}
func (p *ownershipPort) DetachReturn(r Return) error { p.live(); if p.detach != nil { return p.detach(r) }; return nil }
func (p *ownershipPort) WritePackets(packets [][]byte) error { p.live(); if p.write != nil { return p.write(packets) }; return nil }
func (p *ownershipPort) copiedReturn() Return { p.access.Lock(); defer p.access.Unlock(); return p.returns[len(p.returns)-1] }

func ownershipPacket(protocol uint8) ([]byte, forwardPacket) {
	source := netip.MustParseAddrPort("198.18.0.2:12345")
	destination := netip.MustParseAddrPort("203.0.113.1:443")
	if protocol == uint8(header.UDPProtocolNumber) {
		raw := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+1)
		goEncodeUDPPacket(raw,4,source,destination,[]byte{1},1)
		parsed,_:=parseForwardPacket(raw); return raw,parsed
	}
	raw:=make([]byte,header.IPv4MinimumSize+header.TCPMinimumSize)
	ip:=header.IPv4(raw); ip.Encode(&header.IPv4Fields{TotalLength:uint16(len(raw)),TTL:64,Protocol:protocol,SrcAddr:source.Addr(),DstAddr:destination.Addr()})
	tcp:=header.TCP(ip.Payload()); tcp.Encode(&header.TCPFields{SrcPort:source.Port(),DstPort:destination.Port(),DataOffset:header.TCPMinimumSize,Flags:header.TCPFlagSyn})
	parsed,_:=parseForwardPacket(raw); return raw,parsed
}
func waitOwnership(t *testing.T, done <-chan struct{}) {
	t.Helper(); select { case <-done: case <-time.After(5*time.Second): t.Fatal("ownership completion watchdog") }
}
func assertStillOwned(t *testing.T, f *ownershipFixture) {
	t.Helper(); select { case <-f.closed: t.Fatal("owner closed before actual completion"); default: }
}
func ownershipDispatcher(h Handler, w *ownershipWriteback) (*ForwardDispatcher,*ForwardStage) {
	d:=NewForwardDispatcher(h,w,logger.NOP(),UDPNatOptions{},time.Minute); return d,d.NewStage(nil)
}

func TestFlowVerdictOwnershipTransferAndClone(t *testing.T) {
	f:=newOwnershipFixture()
	v:=FlowVerdict{Action:ActionAccept,Ownership:f.flow()}
	copyOnly:=v
	if f.count()!=1 { t.Fatal("value copy retained") }
	clone,err:=v.CloneForDelivery(); if err!=nil { t.Fatal(err) }
	moved:=v.Take(); if v.Ownership!=nil { t.Fatal("move retained source") }
	moved.Release(); copyOnly.Release()
	if f.count()!=1 { t.Fatal("clone not independent") }
	f.retire(); assertStillOwned(t,f); clone.Release(); waitOwnership(t,f.closed)
	legacy:=FlowVerdict{Action:ActionAccept}; clone,err=legacy.CloneForDelivery(); if err!=nil { t.Fatal(err) }; clone.Release()
}

func TestFlowVerdictClassificationDisposesResources(t *testing.T) {
	for _,action:=range []FlowAction{ActionAccept,ActionFlow,ActionReject,ActionDrop,ActionBypass,ActionHijackDNS} {
		f:=newOwnershipFixture(); v:=FlowVerdict{Action:action,Ownership:f.flow(),NewTracker:func() FlowTracker { t.Fatal("classification constructed tracker"); return nil }}
		if v.ClassifyAndRelease()!=action || v.Ownership!=nil || v.Port!=nil || v.NewTracker!=nil { t.Fatal("classification leaked object") }
		f.retire(); waitOwnership(t,f.closed)
	}
}

func TestAcceptCacheDeliverySurvivesRemoval(t *testing.T) {
	for _,protocol:=range []uint8{uint8(header.TCPProtocolNumber),uint8(header.UDPProtocolNumber)} {
		f:=newOwnershipFixture()
		d,s:=ownershipDispatcher(&ownershipHandler{judge:func() FlowVerdict{return FlowVerdict{Action:ActionAccept,Ownership:f.flow()}}},&ownershipWriteback{})
		t.Cleanup(d.Close)
		raw,p:=ownershipPacket(protocol)
		if s.DispatchParsed(raw,ForwardFrameMeta{},&p) { t.Fatal("accept consumed") }; p.verdict.Release()
		raw,p=ownershipPacket(protocol)
		if s.DispatchParsed(raw,ForwardFrameMeta{},&p) { t.Fatal("cache hit consumed") }
		f.retire(); d.Close(); assertStillOwned(t,f)
		if p.verdict.Ownership==nil { t.Fatal("cache hit lost admission") }
		p.verdict.Release(); waitOwnership(t,f.closed)
	}
}

func TestUDPNegativeVerdictTracksSocketOwner(t *testing.T) {
	for _, action := range []FlowAction{ActionDrop, ActionReject} {
		held := true
		judgments := 0
		d, stage := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
			judgments++
			if judgments == 1 {
				return FlowVerdict{Action: action, SocketOwnerValid: func() bool { return held }}
			}
			return FlowVerdict{Action: ActionAccept}
		}}, &ownershipWriteback{})
		raw, _ := ownershipPacket(uint8(header.UDPProtocolNumber))
		if !stage.Dispatch(raw) || !stage.Dispatch(raw) || judgments != 1 {
			t.Errorf("verdict %v: live holder did not keep its cached decision", action)
		}
		held = false
		if stage.Dispatch(raw) || judgments != 2 {
			t.Errorf("verdict %v: replacement holder did not get a fresh decision", action)
		}
		d.Close()
	}
}

type ownerNATWriter struct {
	writes int
}

func (w *ownerNATWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	w.writes++
	buffer.Release()
	return nil
}

type ownerNATHandler struct {
	N.UDPConnectionHandlerEx
	handled chan N.PacketConn
}

func (h ownerNATHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.handled <- conn
}

func TestUDPNatDeliversAdmittedDatagramAfterSenderCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		writer := &ownerNATWriter{}
		handler := ownerNATHandler{handled: make(chan N.PacketConn, 1)}
		nat := NewUDPNat(UDPNatOptions{
			Timeout: time.Minute,
			Handler: handler,
			Prepare: func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
				// Admission saw the sender's socket before it closed.
				return true, withUDPSocketOwner(t.Context(), func() bool { return false }), writer, nil
			},
		})
		if err := nat.Start(); err != nil {
			t.Fatal(err)
		}
		defer nat.Close()
		source := M.ParseSocksaddr("192.0.2.1:40000")
		destination := M.ParseSocksaddr("192.0.2.2:40001")
		nat.NewPacket([][]byte{[]byte("datagram")}, source, destination, nil)
		synctest.Wait()
		select {
		case conn := <-handler.handled:
			packet := buf.New()
			defer packet.Release()
			peer, err := conn.ReadPacket(packet)
			if err != nil || peer != destination || string(packet.Bytes()) != "datagram" {
				t.Fatalf("admitted datagram missing: %v, %v, %q", err, peer, packet.Bytes())
			}
			if err := conn.WritePacket(buf.New(), destination); !errors.Is(err, os.ErrClosed) || writer.writes != 0 {
				t.Fatalf("closed sender received a reply: %v, writes %d", err, writer.writes)
			}
		default:
			t.Fatal("sender close discarded the already admitted datagram")
		}
	})
}

func TestUDPNatReplacesClosedSocketAndRejectsLateReply(t *testing.T) {
	held := true
	firstWriter := &ownerNATWriter{}
	nextWriter := &ownerNATWriter{}
	handler := ownerNATHandler{handled: make(chan N.PacketConn, 2)}
	nat := NewUDPNat(UDPNatOptions{
		Timeout: time.Minute,
		Handler: handler,
		Prepare: func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			if held {
				return true, withUDPSocketOwner(t.Context(), func() bool { return held }), firstWriter, nil
			}
			return true, t.Context(), nextWriter, nil
		},
	})
	if err := nat.Start(); err != nil {
		t.Fatal(err)
	}
	defer nat.Close()
	source := M.ParseSocksaddr("192.0.2.1:40000")
	destination := M.ParseSocksaddr("192.0.2.2:40001")
	key := nat.sessionKey(source, destination)
	conn, ok := nat.getOrCreate(key, source, destination, nil, nil)
	if !ok {
		t.Fatal("failed to create initial session")
	}
	if current, ok := nat.getOrCreate(key, source, destination, nil, nil); !ok || current != conn {
		t.Fatal("open socket did not keep its NAT session")
	}
	held = false
	if err := conn.WritePacket(buf.New(), destination); !errors.Is(err, os.ErrClosed) || firstWriter.writes != 0 {
		t.Fatalf("late reply reached the old writer: %v, writes %d", err, firstWriter.writes)
	}
	replacement, ok := nat.getOrCreate(key, source, destination, nil, nil)
	if !ok || replacement == conn || !conn.isClosed() {
		t.Fatal("rebound socket did not get a new NAT session")
	}
	conn.Close()
	if err := replacement.WritePacket(buf.New(), destination); err != nil || nextWriter.writes != 1 {
		t.Fatalf("closing the old session affected its replacement: %v, writes %d", err, nextWriter.writes)
	}
	if nat.resetUDPClients(udpClients{destination.Addr: true}) != 0 || replacement.isClosed() {
		t.Fatal("resetting a different client closed this session")
	}
	if nat.resetUDPClients(udpClients{source.Addr: true}) != 1 {
		t.Fatal("NAT session reset was not reported")
	}
	if err := replacement.WritePacket(buf.New(), destination); !errors.Is(err, os.ErrClosed) || nextWriter.writes != 1 {
		t.Fatalf("late reply after client stopped using tun: %v, writes %d", err, nextWriter.writes)
	}
}

func TestIdleSweepReleasesAcceptedUDP(t *testing.T) {
	for _, test := range []struct {
		name    string
		refresh bool
	}{
		{name: "idle"},
		{name: "recent_packet", refresh: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newOwnershipFixture()
				d := NewForwardDispatcher(&ownershipHandler{judge: func() FlowVerdict {
					return FlowVerdict{Action: ActionAccept, Ownership: f.flow()}
				}}, &ownershipWriteback{}, logger.NOP(), UDPNatOptions{Timeout: 2 * time.Second}, time.Minute)
				defer d.Close()
				s := d.NewStage(nil)
				d.startIdleSweep()
				raw, _ := ownershipPacket(uint8(header.UDPProtocolNumber))
				s.Dispatch(raw)
				if test.refresh {
					for range int(flowSweepInterval/time.Second) - 1 {
						time.Sleep(time.Second)
						s.Dispatch(raw)
					}
				}
				f.retire()
				assertStillOwned(t, f)
				if test.refresh {
					time.Sleep(time.Second)
					synctest.Wait()
					assertStillOwned(t, f)
				}
				time.Sleep(flowSweepInterval + time.Second)
				synctest.Wait()
				select {
				case <-f.closed:
				default:
					t.Fatal("idle accepted UDP verdict still owns the retired graph")
				}
			})
		})
	}
}

func TestJudgeCloseBeforeStagePublication(t *testing.T) {
	f:=newOwnershipFixture(); entered,release:=make(chan struct{}),make(chan struct{})
	unblock:=sync.OnceFunc(func(){close(release)}); t.Cleanup(unblock)
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func() FlowVerdict { v:=FlowVerdict{Action:ActionAccept,Ownership:f.flow()}; close(entered); <-release; return v }},&ownershipWriteback{})
	t.Cleanup(d.Close); finished:=make(chan struct{})
	go func(){defer close(finished); raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber)); s.DispatchParsed(raw,ForwardFrameMeta{},&p); p.verdict.Release()}()
	waitOwnership(t,entered); f.retire(); d.Close(); assertStillOwned(t,f); unblock(); waitOwnership(t,finished); waitOwnership(t,f.closed)
}

func TestDuplicateJudgeLosingVerdictReleased(t *testing.T) {
	f:=newOwnershipFixture(); entered:=make(chan struct{},2); release:=make(chan struct{}); unblock:=sync.OnceFunc(func(){close(release)}); t.Cleanup(unblock)
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func() FlowVerdict { v:=FlowVerdict{Action:ActionAccept,Ownership:f.flow()}; entered<-struct{}{}; <-release; return v }},&ownershipWriteback{})
	t.Cleanup(d.Close); finished:=make(chan struct{},2)
	for range 2 { go func(){raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber)); s.DispatchParsed(raw,ForwardFrameMeta{},&p); p.verdict.Release(); finished<-struct{}{}}() }
	waitOwnership(t,entered); waitOwnership(t,entered); unblock(); waitOwnership(t,finished); waitOwnership(t,finished)
	if f.count()!=1 { t.Fatalf("expected only winning cache handle, got %d",f.count()) }
	f.retire(); d.Close(); waitOwnership(t,f.closed)
}

func TestSystemUDPReplyHeadroom(t *testing.T) {
	raw, packet := ownershipPacket(uint8(header.UDPProtocolNumber))
	stack := System{ctx: context.Background(), frontHeadroom: 8}
	_, _, writer, _ := stack.preparePacketConnection(
		M.SocksaddrFromNetIP(packet.source), M.SocksaddrFromNetIP(packet.destination), header.IPv4(raw))
	want := stack.frontHeadroom + PacketOffset + header.IPv4MinimumSize + header.UDPMinimumSize
	if got := N.CalculateFrontHeadroom(writer); got != want {
		t.Fatalf("system UDP reply headroom = %d, want %d", got, want)
	}
}

func TestCreateFlowFallbackRetainsCaller(t *testing.T) {
	for _,variant:=range []string{"invalid-address","ipv6-mtu","family","attach-failure","nil-port"} {
		t.Run(variant,func(t *testing.T){
			f:=newOwnershipFixture(); port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")}; f.port=port
			v:=FlowVerdict{Action:ActionFlow,Port:port,Ownership:f.flow()}; raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber)); _=raw
			switch variant { case "invalid-address": port.address=netip.Addr{}; case "ipv6-mtu":p.ipVersion=6;port.mtu=1279; case "family":v.Destination=netip.MustParseAddrPort("[2001:db8::1]:53"); case "attach-failure":port.attach=func(Return)error{return errors.New("attach")};case "nil-port":v.Port=nil }
			d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return v.Take()}},&ownershipWriteback{});t.Cleanup(d.Close)
			if variant!="nil-port" { flow,result:=s.createFlow(&p,v);if flow!=nil || result!=createFlowUnsupported {t.Fatal("expected fallback")}; if v.Ownership==nil {t.Fatal("caller token consumed by failed creation")} }
			v.Release();f.retire();d.Close();waitOwnership(t,f.closed)
		})
	}
}

func TestDecisionOnlyCacheHasNoGraphRetention(t *testing.T) {
	for _, action := range []FlowAction{ActionDrop, ActionReject} {
		f := newOwnershipFixture()
		changed := make(chan struct{})
		calls := 0
		d, s := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
			calls++
			if calls == 1 {
				return FlowVerdict{Action: action, Ownership: f.flow(), ViewChanged: changed}
			}
			return FlowVerdict{Action: ActionAccept}
		}}, &ownershipWriteback{})
		t.Cleanup(d.Close)
		raw, _ := ownershipPacket(uint8(header.UDPProtocolNumber))
		if !s.Dispatch(raw) || !s.Dispatch(raw) || calls != 1 {
			t.Fatalf("decision %d was not cached", action)
		}
		f.retire()
		waitOwnership(t, f.closed)
		close(changed)
		if s.Dispatch(raw) || calls != 2 {
			t.Fatalf("decision %d survived publication", action)
		}
	}
}

func TestAcceptCacheAllStructuralReleaseEvents(t *testing.T) {
	for _,event:=range []string{"expiry","eviction","replacement","reset","close"} {
		t.Run(event,func(t *testing.T){
			f:=newOwnershipFixture();d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return FlowVerdict{Action:ActionAccept,Ownership:f.flow()}}},&ownershipWriteback{});t.Cleanup(d.Close)
			raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber));key:=p.flowKey();s.DispatchParsed(raw,ForwardFrameMeta{},&p);p.verdict.Release()
			f.retire()
			switch event {
			case "expiry":s.access.Lock();s.sweep(int64(defaultUDPTimeout)+d.now()+1);s.access.Unlock();s.drainRetired()
			case "eviction":s.access.Lock();s.evictEntries(d.now());s.access.Unlock();s.drainRetired()
			case "replacement":s.access.Lock();s.insertEntry(key,&flowEntry{action:ActionDrop},d.now());s.access.Unlock();s.drainRetired()
			case "reset":d.ResetNetwork();s.Flush()
			case "close":d.Close()
			}
			waitOwnership(t,f.closed)
		})
	}
}

type exhaustedOwnershipPort struct { *ownershipPort }
func (*exhaustedOwnershipPort) PortSelectorRanges(uint8) []SelectorRange { return []SelectorRange{{Start:49152,Count:1}} }
func (*exhaustedOwnershipPort) ExpandSelectorRanges(uint8) bool { return false }
func (*exhaustedOwnershipPort) ReserveSelector(uint8,netip.AddrPort) bool { return false }
func (*exhaustedOwnershipPort) ReleaseSelector(uint8,netip.AddrPort) {}

func TestSelectorExhaustionReleasesCandidateBeforeScalarReject(t *testing.T) {
	f:=newOwnershipFixture();port:=&exhaustedOwnershipPort{&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")}};f.port=port
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return FlowVerdict{Action:ActionFlow,Port:port,Ownership:f.flow()}}},&ownershipWriteback{});t.Cleanup(d.Close)
	raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber));key:=p.flowKey();if !s.DispatchParsed(raw,ForwardFrameMeta{},&p){t.Fatal("exhaustion must reject")}
	s.access.Lock();entry:=s.table[key];scalar:=entry!=nil&&entry.action==ActionReject&&entry.flow==nil&&entry.verdict.Ownership==nil;s.access.Unlock();if !scalar{t.Fatal("exhaustion retained candidate in cache")}
	f.retire();waitOwnership(t,f.closed)
}

type localUDPPort struct {
	*ownershipPort
	stack *Go
}

func (p *localUDPPort) UpstreamPort() any { return p.stack }

func TestUDPClientReclassificationKeepsOldRepliesOutOfNewFlow(t *testing.T) {
	for _, version := range []uint8{4, 6} {
		family := "IPv4"
		if version == 6 {
			family = "IPv6"
		}
		t.Run(family, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := netip.MustParseAddrPort("198.18.0.2:12345")
				otherClient := netip.MustParseAddrPort("198.18.0.3:12346")
				peer := netip.MustParseAddrPort("203.0.113.1:443")
				secondPeer := netip.MustParseAddrPort("203.0.113.2:443")
				ipHeader := header.IPv4MinimumSize
				if version == 6 {
					client = netip.MustParseAddrPort("[2001:db8:1::2]:12345")
					otherClient = netip.MustParseAddrPort("[2001:db8:1::3]:12346")
					peer = netip.MustParseAddrPort("[2001:db8:2::1]:443")
					secondPeer = netip.MustParseAddrPort("[2001:db8:2::2]:443")
					ipHeader = header.IPv6MinimumSize
				}
				encode := func(source, destination netip.AddrPort, value byte) []byte {
					raw := make([]byte, ipHeader+header.UDPMinimumSize+1)
					goEncodeUDPPacket(raw, version, source, destination, []byte{value}, 1)
					return raw
				}
				forwarded := make(map[byte]netip.AddrPort)
				port := &ownershipPort{
					address: netip.MustParseAddr("192.0.2.1"),
					mtu:     1500,
					write: func(packets [][]byte) error {
						for _, raw := range packets {
							packet, ok := parseForwardPacket(raw)
							if !ok {
								t.Fatal("invalid forwarded packet")
							}
							forwarded[header.UDP(packet.transport).Payload()[0]] = packet.source
						}
						return nil
					},
				}
				stack := &Go{directory: goFlowDirectory{
					reserved:   make(map[goPortKey]struct{}),
					udpSockets: make(map[netip.AddrPort]*GoUDPConn),
				}}
				endpoint := &localUDPPort{ownershipPort: port, stack: stack}
				var replies []byte
				var ownerValid func() bool
				d, stage := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
					return FlowVerdict{Action: ActionFlow, Port: endpoint, SocketOwnerValid: ownerValid}
				}}, &ownershipWriteback{write: func(packets [][]byte) error {
					for _, raw := range packets {
						packet, ok := parseForwardPacket(raw)
						if !ok {
							t.Fatal("invalid returned packet")
						}
						replies = append(replies, header.UDP(packet.transport).Payload()[0])
					}
					return nil
				}})
				defer d.Close()
				const idle = 2 * time.Second
				d.udpTimeout = idle
				d.udpMapping = NATMappingEndpointIndependent
				otherQueue := d.NewStage(nil)
				send := func(queue *ForwardStage, source, destination netip.AddrPort, value byte) {
					t.Helper()
					if !queue.Dispatch(encode(source, destination, value)) {
						t.Fatal("raw UDP was not handled")
					}
					queue.Flush()
					if !forwarded[value].IsValid() {
						t.Fatalf("packet %c did not reach the raw port", value)
					}
				}
				reply := func(source netip.AddrPort, sent, value byte) {
					port.copiedReturn().ReturnPackets([][]byte{encode(source, forwarded[sent], value)})
				}
				send(stage, client, peer, 'a')
				send(otherQueue, client, secondPeer, 'x')
				send(stage, otherClient, peer, 'u')
				if forwarded['a'] != forwarded['x'] || forwarded['a'].Port() != client.Port() ||
					forwarded['u'].Port() != otherClient.Port() {
					t.Fatalf("unexpected initial mapping: %v", forwarded)
				}
				reply(peer, 'a', 'A')
				if (&Go{dispatcher: d}).resetUDPClients(udpClients{client.Addr(): true}) == 0 {
					t.Fatal("forwarded session reset was not reported")
				}
				// An unconsumed return goes to the endpoint's local stack. A late
				// reply there can create a host flow before the client sends again.
				unrelated := netip.AddrPortFrom(peer.Addr(), peer.Port()+1)
				pending := port.copiedReturn().ReturnPackets([][]byte{
					encode(peer, forwarded['a'], 'O'),
					encode(secondPeer, forwarded['x'], 'P'),
					encode(unrelated, forwarded['a'], 'I'),
				})
				if len(pending) != 1 || !bytes.Equal(pending[0], encode(unrelated, forwarded['a'], 'I')) {
					t.Fatalf("expected only unrelated UDP to reach the local stack, got %d packets", len(pending))
				}
				// A local socket can bind the released port during the forwarding idle interval.
				engine := &goEngine{stack: stack}
				socket := &GoUDPConn{engine: engine, local: forwarded['a'], remote: peer, connected: true, openSignal: make(chan struct{})}
				engine.handleUDPOpen(socket)
				if socket.openErr != nil {
					t.Fatal(socket.openErr)
				}
				local := encode(peer, socket.local, 'L')
				pending = port.copiedReturn().ReturnPackets([][]byte{local, encode(secondPeer, socket.local, 'P')})
				if len(pending) != 1 || !bytes.Equal(pending[0], local) {
					t.Fatal("return path did not respect the new local socket")
				}
				stack.directory.removeUDPSocket(socket)
				send(stage, client, peer, 'b')
				reply(peer, 'a', 'O')
				reply(secondPeer, 'x', 'P')
				reply(peer, 'b', 'B')
				reply(peer, 'u', 'U')
				if string(replies) != "ABU" {
					t.Fatalf("replies = %q, want ABU", replies)
				}
				if forwarded['b'] == forwarded['a'] {
					t.Fatal("re-entry reused the old selector inside the UDP idle interval")
				}
				time.Sleep(idle + 2*fragmentSweepInterval)
				held := true
				ownerValid = func() bool { return held }
				send(stage, client, peer, 'c')
				if forwarded['c'] != forwarded['a'] {
					t.Fatal("selector was not reusable after the UDP idle interval")
				}
				// A local socket closes without an explicit gateway reset. Its
				// replacement contacts a different peer before reusing the tuple.
				send(otherQueue, client, unrelated, 's')
				send(otherQueue, client, peer, 'q')
				if forwarded['q'] == forwarded['c'] || forwarded['s'] != forwarded['c'] {
					t.Fatal("unexpected multi-queue selectors")
				}
				reply(peer, 'q', 'Q')
				held = false
				ownerValid = nil
				reply(peer, 'q', 'X')
				reply(peer, 'c', 'O')
				send(otherQueue, client, secondPeer, 'd')
				send(stage, client, peer, 'e')
				// The other queue evicts the old sibling inside the retirement window.
				sibling, _ := parseForwardPacket(encode(client, unrelated, 's'))
				otherQueue.access.Lock()
				key := sibling.flowKey()
				otherQueue.removeEntry(key, otherQueue.table[key], FlowCloseReset)
				otherQueue.access.Unlock()
				otherQueue.drainRetired()
				if len(port.copiedReturn().ReturnPackets([][]byte{encode(unrelated, forwarded['s'], 'Y')})) != 0 {
					t.Fatal("late sibling reply passed to the local stack")
				}
				reply(peer, 'c', 'P')
				reply(secondPeer, 'd', 'D')
				reply(peer, 'e', 'E')
				if forwarded['c'] == forwarded['d'] || forwarded['d'] != forwarded['e'] || string(replies) != "ABUQDE" {
					t.Fatalf("stale socket mapping: %v replies %q", forwarded, replies)
				}
			})
		})
	}
}

type closeOnAttachTracker struct{}

func (closeOnAttachTracker) AttachFlow(handle FlowHandle) { handle.CloseFlow() }
func (closeOnAttachTracker) CountForward(int)            {}
func (closeOnAttachTracker) CountReverse(int)            {}
func (closeOnAttachTracker) FlowEstablished()            {}
func (closeOnAttachTracker) CloseFlow(FlowCloseReason)    {}

func TestForwardFlowClosedDuringAttachConsumesFirstPacket(t *testing.T) {
	for _, protocol := range []struct {
		name   string
		number uint8
	}{{"TCP", uint8(header.TCPProtocolNumber)}, {"UDP", uint8(header.UDPProtocolNumber)}} {
		t.Run(protocol.name, func(t *testing.T) {
			fixture := newOwnershipFixture()
			writes := 0
			port := &ownershipPort{
				fixture: fixture,
				address: netip.MustParseAddr("192.0.2.1"),
				mtu:     1500,
				write: func(packets [][]byte) error {
					writes += len(packets)
					return nil
				},
			}
			fixture.port = port
			tracker := func() FlowTracker { return closeOnAttachTracker{} }
			dispatcher, stage := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
				return FlowVerdict{Action: ActionFlow, Port: port, Ownership: fixture.flow(), NewTracker: tracker}
			}}, &ownershipWriteback{})
			t.Cleanup(func() {
				dispatcher.Close()
				fixture.retire()
				waitOwnership(t, fixture.closed)
			})
			raw, packet := ownershipPacket(protocol.number)
			if !stage.Dispatch(raw) {
				t.Fatal("rejected packet fell back to the local stack")
			}
			stage.Flush()
			stage.access.Lock()
			published := stage.table[packet.flowKey()] != nil
			stage.access.Unlock()
			if writes != 0 || published {
				t.Fatalf("rejected first packet published a flow or reached the old port: %d writes", writes)
			}
			tracker = nil
			raw, _ = ownershipPacket(protocol.number)
			if !stage.Dispatch(raw) {
				t.Fatal("fresh packet did not establish a flow")
			}
			stage.Flush()
			if writes != 1 {
				t.Fatalf("fresh packet did not reach the port: %d writes", writes)
			}
		})
	}
}

func TestUDPClientReclassificationCancelsInFlightReservation(t *testing.T) {
	raw, packet := ownershipPacket(uint8(header.UDPProtocolNumber))
	otherClient := netip.MustParseAddrPort("198.18.0.3:12346")
	otherPacket := func() []byte {
		raw := make([]byte, len(raw))
		goEncodeUDPPacket(raw, 4, otherClient, packet.destination, []byte{2}, 1)
		return raw
	}
	var forwarded []byte
	port := &ownershipPort{
		address: netip.MustParseAddr("192.0.2.1"),
		mtu:     1500,
		write: func(packets [][]byte) error {
			for _, raw := range packets {
				forwarded = append(forwarded, raw[len(raw)-1])
			}
			return nil
		},
	}
	var beforePublish func() FlowTracker
	judgments := 0
	d, stage := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
		judgments++
		return FlowVerdict{Action: ActionFlow, Port: port, NewTracker: beforePublish}
	}}, &ownershipWriteback{})
	defer d.Close()
	d.udpMapping = NATMappingEndpointIndependent
	if !stage.Dispatch(otherPacket()) {
		t.Fatal("unaffected client did not establish a flow")
	}
	d.portsAccess.Lock()
	nat := d.ports[port].nat
	d.portsAccess.Unlock()
	mappingKey := natMappingKey{logicalPort: port, dispatcher: d, portAddress: port.address, client: packet.source}
	beforePublish = func() FlowTracker {
		// The first mapping is reserved, but its flow has not been published.
		d.resetUDPClients(udpClients{packet.source.Addr(): true})
		return nil
	}
	if !stage.Dispatch(raw) {
		t.Fatal("in-flight packet was not consumed")
	}
	stage.Flush()
	if string(forwarded) != "\x02" {
		t.Errorf("forwarded payloads = %v, want only the unaffected client's packet", forwarded)
	}
	nat.access.RLock()
	staleMapping := nat.mappings[mappingKey]
	nat.access.RUnlock()
	if staleMapping != nil {
		t.Error("canceled reservation left its NAT mapping")
	}
	beforePublish = nil
	raw, _ = ownershipPacket(uint8(header.UDPProtocolNumber))
	if !stage.Dispatch(otherPacket()) || judgments != 2 {
		t.Fatal("reset disturbed the unaffected client's flow")
	}
	if !stage.Dispatch(raw) {
		t.Fatal("reset client could not establish a fresh flow")
	}
	stage.Flush()
	if string(forwarded) != "\x02\x02\x01" || judgments != 3 {
		t.Fatalf("forwarded payloads = %v, judgments = %d, want [2 2 1] and 3", forwarded, judgments)
	}
}

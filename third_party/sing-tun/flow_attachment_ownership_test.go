package tun

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

func TestCopiedReturnCallbackSealedAndRunningCallbackJoined(t *testing.T) {
	for _,headroom:=range []bool{false,true} {
		f:=newOwnershipFixture(); entered,release:=make(chan struct{}),make(chan struct{}); unblock:=sync.OnceFunc(func(){close(release)});defer unblock()
		port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")};f.port=port
		w:=&ownershipWriteback{headroom:func()int{close(entered);<-release;return 0}}
		d,_:=ownershipDispatcher(&ownershipHandler{},w);t.Cleanup(d.Close)
		root:=f.flow();use:=d.natFor(port,root);if use==nil{t.Fatal("attach")};r:=use.returnPath;copied:=port.copiedReturn()
		finished:=make(chan struct{});go func(){defer close(finished);if headroom{copied.ReturnHeadroom()}else{copied.ReturnPackets(nil)}}()
		waitOwnership(t,entered);f.retire();root.Release();use.release();assertStillOwned(t,f)
		// Wait for the detach worker's writer to queue behind the admitted read.
		deadline := time.Now().Add(5 * time.Second)
		for r.gate.access.TryRLock() {
			r.gate.access.RUnlock()
			if time.Now().After(deadline) {
				t.Fatal("detach worker did not join admitted callback")
			}
			runtime.Gosched()
		}
		late := make(chan struct{})
		go func() {
			defer close(late)
			if copied.ReturnHeadroom() != 0 {
				t.Error("late callback entered sealed target")
			}
		}()
		waitOwnership(t, late)
		unblock();waitOwnership(t,finished);waitOwnership(t,r.detached);waitOwnership(t,f.closed)
	}
}

func TestSharedPortNATAttachmentsDrainIndependently(t *testing.T) {
	f:=newOwnershipFixture();port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")};f.port=port;root:=f.flow()
	d1,_:=ownershipDispatcher(&ownershipHandler{},&ownershipWriteback{});d2,_:=ownershipDispatcher(&ownershipHandler{},&ownershipWriteback{});t.Cleanup(d1.Close);t.Cleanup(d2.Close)
	u1,u2:=d1.natFor(port,root),d2.natFor(port,root);if u1.returnPath.nat!=u2.returnPath.nat{t.Fatal("global NAT not shared")}
	r1,r2:=u1.returnPath,u2.returnPath;d1.Close();u1.release();waitOwnership(t,r1.detached)
	portNATAccess.Lock();kept:=portNATs[port]==r2.nat;portNATAccess.Unlock();if !kept{t.Fatal("first detach removed second attachment")}
	f.retire();root.Release();u2.release();waitOwnership(t,r2.detached);waitOwnership(t,f.closed)
	portNATAccess.Lock();_,exists:=portNATs[port];portNATAccess.Unlock();if exists{t.Fatal("last detach retained global NAT")}
}

func TestStagedWritePinsPortAfterTableRemoval(t *testing.T) {
	f:=newOwnershipFixture();entered,release:=make(chan struct{}),make(chan struct{});unblock:=sync.OnceFunc(func(){close(release)});t.Cleanup(unblock)
	port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1"),write:func([][]byte)error{close(entered);<-release;return nil}};f.port=port
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return FlowVerdict{Action:ActionFlow,Port:port,Ownership:f.flow()}}},&ownershipWriteback{});t.Cleanup(d.Close)
	raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber));key:=p.flowKey();if !s.DispatchParsed(raw,ForwardFrameMeta{},&p){t.Fatal("flow not installed")}
	finished:=make(chan struct{});go func(){defer close(finished);s.Flush()}();waitOwnership(t,entered)
	s.teardownFlow(key,FlowCloseReset);f.retire();d.Close();assertStillOwned(t,f)
	unblock();waitOwnership(t,finished);waitOwnership(t,f.closed)
	s.access.Lock();remaining:=len(s.ports);s.access.Unlock();if remaining!=0{t.Fatal("retired staging entry retained")}
}

func TestCloseBeforeFlushDiscardsQueuedOwnership(t *testing.T) {
	f:=newOwnershipFixture();port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1"),write:func([][]byte)error{t.Error("closed queue was written");return nil}};f.port=port
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return FlowVerdict{Action:ActionFlow,Port:port,Ownership:f.flow()}}},&ownershipWriteback{});t.Cleanup(d.Close)
	raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber));s.DispatchParsed(raw,ForwardFrameMeta{},&p);f.retire();d.Close();s.Flush();waitOwnership(t,f.closed)
}

func TestFragmentAndLookupOutliveStructuralRemoval(t *testing.T) {
	f:=newOwnershipFixture();port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")};f.port=port
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return FlowVerdict{Action:ActionFlow,Port:port,Ownership:f.flow()}}},&ownershipWriteback{});t.Cleanup(d.Close)
	raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber));key:=p.flowKey();s.DispatchParsed(raw,ForwardFrameMeta{},&p);s.Flush()
	s.access.Lock();flow:=s.table[key].flow;s.access.Unlock()
	use:=flow.nat.lookupOwned(flow.reverseKey);if use==nil{t.Fatal("retained lookup")}
	r:=flow.attachment.returnPath;fragment:=fragmentKey{source:port.address,destination:p.source.Addr(),protocol:uint8(header.UDPProtocolNumber),id:7}
	r.fragments.insert(fragment,use,&flow.reverseRule,8,d.now());use.release()
	s.teardownFlow(key,FlowCloseReset);f.retire();assertStillOwned(t,f)
	entry:=r.fragments.lookup(fragment,fragmentInfo{offset:8,payload:make([]byte,8)},d.now());if entry==nil{t.Fatal("fragment lost after structural removal")}
	r.fragments.clear();assertStillOwned(t,f);entry.use.release();waitOwnership(t,f.closed)
}

func TestTrackerFinishDoesNotReleaseTombstone(t *testing.T) {
	f:=newOwnershipFixture();port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")};f.port=port
	d,s:=ownershipDispatcher(&ownershipHandler{judge:func()FlowVerdict{return FlowVerdict{Action:ActionFlow,Port:port,Ownership:f.flow()}}},&ownershipWriteback{});t.Cleanup(d.Close)
	raw,p:=ownershipPacket(uint8(header.UDPProtocolNumber));key:=p.flowKey();s.DispatchParsed(raw,ForwardFrameMeta{},&p);s.Flush()
	s.access.Lock();entry:=s.table[key];flow:=entry.flow;s.access.Unlock();flow.report(FlowCloseFinished)
	use:=flow.nat.lookupOwned(flow.reverseKey);if use==nil{t.Fatal("lookup after tracker report")}
	s.access.Lock();tombstoneEntry(entry,d.now());s.access.Unlock();f.retire();assertStillOwned(t,f)
	s.teardownFlow(key,FlowCloseReset);assertStillOwned(t,f);use.release();waitOwnership(t,f.closed)
}

func TestDetachFailureQuarantinesReservation(t *testing.T) {
	f:=newOwnershipFixture();attempted:=make(chan struct{});port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1"),detach:func(Return)error{close(attempted);return errors.New("native detach unconfirmed")}};f.port=port;root:=f.flow()
	d,_:=ownershipDispatcher(&ownershipHandler{},&ownershipWriteback{});t.Cleanup(d.Close);use:=d.natFor(port,root);r:=use.returnPath
	f.retire();root.Release();use.release();waitOwnership(t,attempted)
	// The error is deliberately sticky. It must not manufacture successful
	// resource drain, remove global storage, or retry an uncertain detach.
	assertStillOwned(t,f);d.portsAccess.Lock();kept:=d.ports[port]==r;d.portsAccess.Unlock();if !kept{t.Fatal("quarantine lost")}
}

func TestReentrantPortAttachCanCloseDispatcher(t *testing.T) {
	f:=newOwnershipFixture();port:=&ownershipPort{fixture:f,address:netip.MustParseAddr("192.0.2.1")};f.port=port;root:=f.flow()
	d,_:=ownershipDispatcher(&ownershipHandler{},&ownershipWriteback{});t.Cleanup(d.Close);port.attach=func(Return)error{d.Close();return nil}
	finished:=make(chan struct{});go func(){defer close(finished);if use:=d.natFor(port,root);use!=nil{use.release()}}();waitOwnership(t,finished)
	f.retire();root.Release();waitOwnership(t,f.closed)
}

func TestIdleRetiredAttachmentsDoNotRequireTUNClose(t *testing.T) {
	d, _ := ownershipDispatcher(&ownershipHandler{}, &ownershipWriteback{})
	t.Cleanup(d.Close)
	for _, test := range []struct {
		name          string
		physical     bool
		releaseBefore bool
	}{
		{name: "graph"},
		{name: "physical_with_active_use", physical: true},
		{name: "physical_after_last_use", physical: true, releaseBefore: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for range 8 {
				f := newOwnershipFixture()
				physical := make(chan struct{})
				f.physicalRetiring = physical
				port := &ownershipPort{fixture: f, address: netip.MustParseAddr("192.0.2.1")}
				f.port = port
				root := f.flow()
				use := d.natFor(port, root)
				if test.releaseBefore {
					use.release()
				}
				if test.physical {
					close(physical)
				} else {
					f.retire()
				}
				if !test.releaseBefore {
					use.release()
				}
				waitOwnership(t, use.returnPath.completion)
				if f.count() != 1 {
					t.Fatal("port retirement retained the attachment lease")
				}
				if test.physical {
					// The graph was still live while the attachment detached.
					f.retire()
				}
				root.Release()
				waitOwnership(t, f.closed)
			}
		})
	}
	d.portsAccess.Lock()
	count := len(d.ports)
	d.portsAccess.Unlock()
	if count != 0 {
		t.Fatalf("idle obsolete attachments: %d", count)
	}
}

func TestPhysicalRetirementFailsBoundFlows(t *testing.T) {
	f := newOwnershipFixture()
	physical := make(chan struct{})
	f.physicalRetiring = physical
	port := &ownershipPort{fixture: f, address: netip.MustParseAddr("192.0.2.1")}
	f.port = port
	var returned [][]byte
	d, s := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
		return FlowVerdict{Action: ActionFlow, Port: port, Ownership: f.flow()}
	}}, &ownershipWriteback{write: func(packets [][]byte) error { returned = append(returned, packets...); return nil }})
	t.Cleanup(d.Close)
	tcpPacket := func(sourcePort uint16, flags header.TCPFlags) ([]byte, forwardPacket) {
		raw := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
		ip := header.IPv4(raw)
		ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(raw)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: netip.MustParseAddr("198.18.0.2"), DstAddr: netip.MustParseAddr("203.0.113.1")})
		header.TCP(ip.Payload()).Encode(&header.TCPFields{SrcPort: sourcePort, DstPort: 443, DataOffset: header.TCPMinimumSize, Flags: flags})
		parsed, _ := parseForwardPacket(raw)
		return raw, parsed
	}
	raw, p := tcpPacket(12345, header.TCPFlagSyn)
	key := p.flowKey()
	if !s.DispatchParsed(raw, ForwardFrameMeta{}, &p) {
		t.Fatal("flow not installed")
	}
	s.Flush()
	s.access.Lock()
	r := s.table[key].flow.attachment.returnPath
	s.access.Unlock()

	// The restored physical port has a fresh lifetime.
	f.access.Lock()
	f.physicalRetiring = make(chan struct{})
	f.access.Unlock()
	close(physical)
	// The idle established flow must not keep the retired attachment alive.
	waitOwnership(t, r.completion)

	raw, p = tcpPacket(12345, header.TCPFlagAck)
	if !s.DispatchParsed(raw, ForwardFrameMeta{}, &p) {
		t.Fatal("retired flow packet fell through")
	}
	s.Flush()
	if len(returned) != 1 || header.TCP(header.IPv4(returned[0]).Payload()).Flags()&header.TCPFlagRst == 0 {
		t.Fatalf("retired flow was not reset: %d replies", len(returned))
	}

	raw, p = tcpPacket(23456, header.TCPFlagSyn)
	if !s.DispatchParsed(raw, ForwardFrameMeta{}, &p) {
		t.Fatal("new flow did not reach the restored port")
	}
	s.access.Lock()
	entry := s.table[p.flowKey()]
	s.access.Unlock()
	if entry == nil || entry.action != ActionFlow || entry.flow.attachment.returnPath == r {
		t.Fatal("new flow reused the retired attachment")
	}
}

// This wrapper blocks only the attachment's final Release, after NAT cleanup.
// Its Retain method deliberately returns the underlying independent handle.
type attachmentTailOwner struct {
	PortOwnership
	entered chan struct{}
	release <-chan struct{}
}
func (o *attachmentTailOwner) Release() { close(o.entered); <-o.release; o.PortOwnership.Release() }
type attachmentTailFlow struct {
	FlowOwnership
	entered chan struct{}
	release <-chan struct{}
}
func (o *attachmentTailFlow) RetainPort(port Port) (PortOwnership, error) {
	owner, err := o.FlowOwnership.RetainPort(port)
	if err != nil { return nil, err }
	return &attachmentTailOwner{owner, o.entered, o.release}, nil
}

func TestWaitDetachedIncludesCleanupTail(t *testing.T) {
	f := newOwnershipFixture()
	port := &ownershipPort{fixture:f, address:netip.MustParseAddr("192.0.2.1")}; f.port = port
	d, _ := ownershipDispatcher(&ownershipHandler{}, &ownershipWriteback{})
	entered, release := make(chan struct{}), make(chan struct{})
	root := f.flow()
	use := d.natFor(port, &attachmentTailFlow{root, entered, release}); r := use.returnPath
	unblock := sync.OnceFunc(func(){ close(release) })
	t.Cleanup(func(){ unblock(); waitOwnership(t, r.completion) })
	f.retire(); root.Release(); d.Close(); use.release()
	waitOwnership(t, entered)
	ctx, cancel := context.WithCancel(context.Background()); cancel()
	if err := d.WaitDetached(ctx); !errors.Is(err, context.Canceled) { t.Fatalf("incomplete cleanup certified: %v", err) }
	d.portsAccess.Lock(); kept := d.ports[port] == r; d.portsAccess.Unlock()
	if !kept { t.Fatal("cleanup tail removed from completion census") }
	unblock(); waitOwnership(t, r.completion)
	if err := d.WaitDetached(context.Background()); err != nil { t.Fatal(err) }
	waitOwnership(t, f.closed)
}

func TestDetachPanicIsStickyQuarantine(t *testing.T) {
	f := newOwnershipFixture()
	port := &ownershipPort{fixture:f, address:netip.MustParseAddr("192.0.2.1"), detach:func(Return)error{ panic("native uncertain") }}; f.port = port
	d, _ := ownershipDispatcher(&ownershipHandler{}, &ownershipWriteback{})
	root := f.flow(); use := d.natFor(port, root); r := use.returnPath
	f.retire(); root.Release(); d.Close(); use.release()
	waitOwnership(t, r.completion); waitOwnership(t, r.fragmentDone)
	if err := d.WaitDetached(context.Background()); err == nil { t.Fatal("panic certified as detach") }
	if err := d.WaitDetached(context.Background()); err == nil { t.Fatal("quarantine result was not sticky") }
	assertStillOwned(t, f)
	d.portsAccess.Lock(); kept := d.ports[port] == r; d.portsAccess.Unlock()
	if !kept { t.Fatal("quarantine evidence removed") }
}

func TestAttachPanicAfterCopiedCallbackQuarantines(t *testing.T) {
	f := newOwnershipFixture()
	port := &ownershipPort{fixture:f, address:netip.MustParseAddr("192.0.2.1"), attach:func(Return)error{ panic("after native copy") }}; f.port = port
	d, _ := ownershipDispatcher(&ownershipHandler{}, &ownershipWriteback{})
	root := f.flow()
	if use := d.natFor(port, root); use != nil { t.Fatal("uncertain attachment admitted") }
	d.portsAccess.Lock(); r := d.ports[port]; d.portsAccess.Unlock()
	if r == nil { t.Fatal("lost uncertain reservation") }
	waitOwnership(t, r.ready); waitOwnership(t, r.completion)
	if got := port.copiedReturn().ReturnHeadroom(); got != 0 { t.Fatal("copied callback entered after panic") }
	f.retire(); root.Release(); d.Close()
	if err := d.WaitDetached(context.Background()); !errors.Is(err, errAttachmentPanic) { t.Fatalf("uncertain attachment certified: %v", err) }
	assertStillOwned(t, f)
}

type panickingPortAcquisition struct { FlowOwnership }
func (p *panickingPortAcquisition) RetainPort(Port) (PortOwnership, error) { panic("acquisition uncertain") }

func TestRetainPortPanicPublishesStickyReadiness(t *testing.T) {
	f := newOwnershipFixture()
	port := &ownershipPort{fixture:f, address:netip.MustParseAddr("192.0.2.1")}; f.port = port
	d, _ := ownershipDispatcher(&ownershipHandler{}, &ownershipWriteback{})
	root := f.flow(); defer root.Release()
	if use := d.natFor(port, &panickingPortAcquisition{root}); use != nil { t.Fatal("uncertain acquisition admitted") }
	d.portsAccess.Lock(); r := d.ports[port]; d.portsAccess.Unlock()
	if r == nil { t.Fatal("lost uncertain acquisition evidence") }
	waitOwnership(t, r.ready); waitOwnership(t, r.completion)
	d.Close()
	if err := d.WaitDetached(context.Background()); !errors.Is(err, errAttachmentPanic) { t.Fatalf("uncertain acquisition certified: %v", err) }
	if err := d.WaitDetached(context.Background()); !errors.Is(err, errAttachmentPanic) { t.Fatalf("lost sticky uncertainty: %v", err) }
}

type routedOwnershipPort struct {
	*ownershipPort
}

func (*routedOwnershipPort) RoutedPort() {}

func TestRoutedReturnRetainsOriginalAttachment(t *testing.T) {
	fixture := newOwnershipFixture()
	receiver, receiverStage := ownershipDispatcher(&ownershipHandler{}, &ownershipWriteback{})
	t.Cleanup(receiver.Close)
	protocol := uint8(header.UDPProtocolNumber)
	request, parsed := ownershipPacket(protocol)
	client := parsed.source
	destination := parsed.destination
	host := netip.MustParseAddrPort("192.0.2.1:9953")
	var forwarded forwardPacket
	port := &routedOwnershipPort{&ownershipPort{
		fixture: fixture,
		address: host.Addr(),
		attach:  receiver.attachReturn,
		detach: func(path Return) error {
			receiver.detachReturn(path)
			return nil
		},
		write: func(packets [][]byte) error {
			if len(packets) != 1 {
				t.Fatalf("forwarded packets: %d", len(packets))
			}
			forwarded, _ = parseForwardPacket(packets[0])
			return nil
		},
	}}
	fixture.port = port
	returns := 0
	source, sourceStage := ownershipDispatcher(&ownershipHandler{judge: func() FlowVerdict {
		return FlowVerdict{Action: ActionFlow, Port: port, Destination: host, Ownership: fixture.flow()}
	}}, &ownershipWriteback{
		headroom: func() int { return 4 },
		write: func(packets [][]byte) error {
			assertStillOwned(t, fixture)
			returned, valid := parseForwardPacket(packets[0][4:])
			if !valid || returned.source != destination || returned.destination != client {
				t.Fatalf("returned tuple: %v to %v", returned.source, returned.destination)
			}
			returns++
			return nil
		},
	})
	t.Cleanup(source.Close)
	if !sourceStage.DispatchParsed(request, ForwardFrameMeta{}, &parsed) {
		t.Fatal("routed port rejected its existing callback lease")
	}
	sourceStage.Flush()
	if forwarded.source != client || forwarded.destination != host {
		t.Fatalf("routed forward tuple: %v to %v", forwarded.source, forwarded.destination)
	}
	reply := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+1)
	goEncodeUDPPacket(reply, 4, host, client, []byte{1}, 1)
	returned, _ := parseForwardPacket(reply)
	if !receiverStage.returnParsed(reply, ForwardFrameMeta{}, &returned) || returns != 1 {
		t.Fatal("routed return did not reach its owner")
	}

	fixture.retire()
	source.Close()
	waitOwnership(t, fixture.closed)
	goEncodeUDPPacket(reply, 4, host, client, []byte{1}, 1)
	returned, _ = parseForwardPacket(reply)
	if receiverStage.returnParsed(reply, ForwardFrameMeta{}, &returned) {
		t.Fatal("routed return consumed by a retired attachment")
	}
}

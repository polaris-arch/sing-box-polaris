package route

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	out "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/log"
	vm "github.com/sagernet/sing-vmess"
	vl "github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

type finalVirtualDialer struct {
	source adapter.RuntimeResourceSource
	conn   net.Conn
}

func (d finalVirtualDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return out.DialRuntimeConn(ctx, d.source, func(context.Context) (net.Conn, error) { return d.conn, nil })
}

func (d finalVirtualDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	panic("not called")
}

type finalReadObserved struct {
	net.Conn
	entered chan struct{}
	once    sync.Once
}

func (c *finalReadObserved) Read(b []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	return c.Conn.Read(b)
}

func routedSetupMetadata(destination string) adapter.InboundContext {
	return adapter.InboundContext{Destination: M.ParseSocksaddr(destination), OutboundChain: []adapter.Outbound{&referenceTestOutbound{tag: "routed"}}}
}

// This tests a shared route/lease contract with actual bidirectional Copy loops,
// not MASQUE/Cronet, a full Box, or the CI failure's unretained error body.
func TestFinalLogicalFlowActualTCPAndOwner(t *testing.T) {
	t.Log("entered actual shared route NewConnection/Copy/owner before-reproduction")
	host, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, echo := net.Pipe()
	defer raw.Close()
	defer echo.Close()
	incoming, caller := net.Pipe()
	defer incoming.Close()
	defer caller.Close()
	cleanupStarted := make(chan struct{})
	owner, err := runtimegraph.NewResourceOwner(host, adapter.RuntimeResourceID{Incarnation: "review-virtual-flow", Sequence: 1}, nil, func() error { close(cleanupStarted); return raw.Close() })
	if err != nil {
		t.Fatal(err)
	}
	parent, err := owner.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Release()
	defer owner.Seal()
	inboundObserved := &finalReadObserved{Conn: incoming, entered: make(chan struct{})}
	outboundObserved := &finalReadObserved{Conn: raw, entered: make(chan struct{})}
	manager := NewConnectionManager(context.Background(), log.NewNOPFactory().Logger())
	manager.trafficStats = trafficcontrol.NewManager()
	flowDone := make(chan struct{})
	var doneOnce sync.Once
	manager.NewConnection(adapter.ContextWithRuntimeResourceLease(host, parent), finalVirtualDialer{owner, outboundObserved}, inboundObserved, routedSetupMetadata("virtual.invalid:443"), func(error) { doneOnce.Do(func() { close(flowDone) }) })
	for _, ready := range []<-chan struct{}{inboundObserved.entered, outboundObserved.entered} {
		select {
		case <-ready:
		case <-time.After(time.Second):
			t.Fatal("copy worker did not start")
		}
	}
	exchange := func(writer net.Conn, reader net.Conn, payload string) {
		t.Helper()
		writer.SetWriteDeadline(time.Now().Add(time.Second))
		reader.SetReadDeadline(time.Now().Add(time.Second))
		defer writer.SetWriteDeadline(time.Time{})
		defer reader.SetReadDeadline(time.Time{})
		errc := make(chan error, 1)
		go func() { _, err := io.WriteString(writer, payload); errc <- err }()
		received := make([]byte, len(payload))
		if _, err := io.ReadFull(reader, received); err != nil {
			t.Fatal(err)
		}
		if string(received) != payload {
			t.Fatal("payload changed")
		}
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	exchange(caller, echo, "real-upload")
	exchange(echo, caller, "real-download")
	if n := manager.Count(); n != 0 {
		t.Fatalf("unexpected tracked physical sockets: %d", n)
	}
	if n := manager.diagnosticTasks.Load(); n != 2 {
		t.Fatalf("expected 2 actual copy tasks, got %d", n)
	}
	// Reproduce final host cancellation + sealed owner + actual manager CloseAll.
	parent.Release()
	owner.Seal()
	manager.CloseAll()
	exchange(caller, echo, "retired-hot-upload")
	exchange(echo, caller, "retired-hot-download")
	cancel()
	observer, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	if err := owner.WaitClosed(observer); err != context.DeadlineExceeded {
		t.Fatalf("expected observed live owner, got %v", err)
	}
	select {
	case <-cleanupStarted:
		t.Fatal("owner cleanup started despite live virtual flow")
	default:
	}
	if n := manager.diagnosticTasks.Load(); n != 2 {
		t.Fatalf("copy tasks exited before actual close: %d", n)
	}
	select {
	case <-flowDone:
		t.Fatal("CloseAll unexpectedly closed untracked flow")
	default:
	}
	// Final-only logical close, not caller EOF, must retire both actual Copy tails.
	manager.StopFinal()
	closed := make(chan error, 1)
	go func() { closed <- manager.closeRuntimeTasks() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manager did not join after real flow close")
	}
	ctx, stop2 := context.WithTimeout(context.Background(), time.Second)
	defer stop2()
	if err := owner.WaitClosed(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-flowDone:
	default:
		t.Fatal("terminal callback missing")
	}
	if succeeded, failed := manager.trafficStats.ConnectionSetupTotals(); succeeded != 1 || failed != 0 {
		t.Fatalf("TCP setup totals = (%d, %d), want (1, 0)", succeeded, failed)
	}
	t.Log("actual bidirectional payload passed; host cancel+owner seal+CloseAll left virtual flow alive; new final-only logical stop joined tasks and released owner")
}

// Both packet-copy workers really block in distinct virtual stream-backed
// packet objects. No raw physical registry entry can rescue this final close.
type finalPacketDialer struct {
	source adapter.RuntimeResourceSource
	conn   net.PacketConn
}

func (d finalPacketDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	panic("not used")
}

func (d finalPacketDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return out.ListenRuntimePacket(ctx, d.source, func(context.Context) (net.PacketConn, error) { return d.conn, nil })
}

func TestFinalLogicalFlowActualPacketCopyAndOwner(t *testing.T) {
	host, cancel := context.WithCancel(context.Background())
	defer cancel()
	raw, peer := net.Pipe()
	defer peer.Close()
	defer raw.Close()
	incoming, client := net.Pipe()
	defer client.Close()
	defer incoming.Close()
	owner, err := runtimegraph.NewResourceOwner(host, adapter.RuntimeResourceID{Incarnation: "final-packet-flow", Sequence: 1}, nil, func() error { return raw.Close() })
	if err != nil {
		t.Fatal(err)
	}
	parent, err := owner.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Release()
	defer owner.Seal()
	a := &finalReadObserved{Conn: incoming, entered: make(chan struct{})}
	b := &finalReadObserved{Conn: raw, entered: make(chan struct{})}
	local := bufio.NewPacketConn(bufio.NewUnbindPacketConn(a))
	remote := bufio.NewUnbindPacketConn(b)
	manager := NewConnectionManager(context.Background(), log.NewNOPFactory().Logger())
	manager.trafficStats = trafficcontrol.NewManager()
	manager.NewPacketConnection(adapter.ContextWithRuntimeResourceLease(host, parent), finalPacketDialer{owner, remote}, local, routedSetupMetadata("virtual.invalid:12345"), nil)
	managerAwait(t, a.entered)
	managerAwait(t, b.entered)
	if manager.Count() != 0 || manager.diagnosticTasks.Load() != 2 {
		t.Fatal("expected actual two virtual packet workers and no physical sockets")
	}
	cancel()
	parent.Release()
	owner.Seal()
	manager.CloseAll()
	ctx, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err = owner.WaitClosed(ctx)
	stop()
	if err != context.DeadlineExceeded {
		t.Fatalf("legacy CloseAll did not reproduce retained packet flow: %v", err)
	}
	manager.StopFinal()
	if err = finalAwaitClose(t, manager); err != nil {
		t.Fatal(err)
	}
	ctx, stop = context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err = owner.WaitClosed(ctx); err != nil {
		t.Fatal(err)
	}
	if manager.diagnosticTasks.Load() != 0 {
		t.Fatal("packet tails remain")
	}
	if succeeded, failed := manager.trafficStats.ConnectionSetupTotals(); succeeded != 1 || failed != 0 {
		t.Fatalf("UDP setup totals = (%d, %d), want (1, 0)", succeeded, failed)
	}
}

type failedSetupDialer struct{ err error }

func (d failedSetupDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, d.err
}

func (d failedSetupDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, d.err
}

func TestConnectionSetupCountsOnlyRoutedOutcomes(t *testing.T) {
	manager := finalManager()
	manager.trafficStats = trafficcontrol.NewManager()
	dialError := errors.New("dial failed")
	for _, test := range []struct {
		name      string
		udp       bool
		connected bool
		probe     bool
		dialErr   error
		want      int64
	}{
		{name: "TCP", dialErr: dialError, want: 1},
		{name: "UDP connect", udp: true, connected: true, dialErr: context.DeadlineExceeded, want: 2},
		{name: "UDP listen", udp: true, dialErr: dialError, want: 3},
		{name: "probe", probe: true, dialErr: dialError, want: 3},
		{name: "cancellation", dialErr: context.Canceled, want: 3},
		{name: "closed", dialErr: net.ErrClosed, want: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			metadata := routedSetupMetadata("virtual.invalid:443")
			metadata.UDPConnect = test.connected
			ctx := t.Context()
			if test.probe {
				ctx = urltest.ContextWithScopedProbe(ctx)
			}
			incoming, caller := net.Pipe()
			defer caller.Close()
			defer incoming.Close()
			dialer := failedSetupDialer{test.dialErr}
			if test.udp {
				manager.NewPacketConnection(ctx, dialer, bufio.NewPacketConn(bufio.NewUnbindPacketConn(incoming)), metadata, nil)
			} else {
				manager.NewConnection(ctx, dialer, incoming, metadata, nil)
			}
			if succeeded, failed := manager.trafficStats.ConnectionSetupTotals(); succeeded != 0 || failed != test.want {
				t.Fatalf("setup totals = (%d, %d), want (0, %d)", succeeded, failed, test.want)
			}
		})
	}
}

type setupPacketReader struct{ remaining int }

func (r *setupPacketReader) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if r.remaining == 0 {
		return M.Socksaddr{}, io.EOF
	}
	r.remaining--
	buffer.Extend(1)[0] = 42
	return M.ParseSocksaddr("127.0.0.1:53"), nil
}

type setupPacketSink struct {
	writes int
	failAt int
	err    error
}

func (w *setupPacketSink) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	w.writes++
	if w.writes == w.failAt {
		return w.err
	}
	return nil
}

func TestLazyPacketSetupUsesOnlyTheFirstActualWrite(t *testing.T) {
	firstWriteError := errors.New("lazy write failed")
	for _, test := range []struct {
		name      string
		packets   int
		failAt    int
		wantCount int
		wantError error
	}{
		{name: "no datagram"},
		{name: "first write fails", packets: 2, failAt: 1, wantCount: 1, wantError: firstWriteError},
		{name: "later write fails", packets: 2, failAt: 2, wantCount: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			sink := &setupPacketSink{failAt: test.failAt, err: firstWriteError}
			var outcomes []error
			writer := &packetSetupWriter{PacketWriter: sink, firstWriteSetup: firstWriteSetup{report: func(err error) { outcomes = append(outcomes, err) }}}
			_, _ = bufio.CopyPacket(writer, &setupPacketReader{remaining: test.packets})
			if len(outcomes) != test.wantCount || len(outcomes) != 0 && outcomes[0] != test.wantError {
				t.Fatalf("setup outcomes = %v, want count %d and error %v", outcomes, test.wantCount, test.wantError)
			}
			if test.failAt == 2 && (sink.writes != 2 || N.UnwrapPacketWriter(writer) != sink) {
				t.Fatal("successful first write did not release the wrapper for subsequent packets")
			}
		})
	}
}

type setupStreamSink struct{ err error }

func (w setupStreamSink) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, io.EOF
	}
	if w.err != nil {
		return 0, w.err
	}
	return len(data), nil
}

func TestLazyStreamSetupIgnoresEmptyWrites(t *testing.T) {
	writeError := errors.New("lazy stream write failed")
	for _, test := range []struct {
		name, payload string
		writeError    error
	}{
		{name: "no payload"},
		{name: "first payload succeeds", payload: "data"},
		{name: "first payload fails", payload: "data", writeError: writeError},
	} {
		t.Run(test.name, func(t *testing.T) {
			var outcomes []error
			writer := &streamSetupWriter{
				ExtendedWriter:  bufio.NewExtendedWriter(setupStreamSink{err: test.writeError}),
				firstWriteSetup: firstWriteSetup{report: func(err error) { outcomes = append(outcomes, err) }},
			}
			if _, err := writer.Write(nil); err != io.EOF || len(outcomes) != 0 {
				t.Fatalf("empty write = %v, %v", err, outcomes)
			}
			_, _ = bufio.Copy(writer, io.LimitReader(strings.NewReader(test.payload), int64(len(test.payload))))
			if test.payload == "" {
				if len(outcomes) != 0 {
					t.Fatalf("no payload recorded an outcome: %v", outcomes)
				}
			} else if len(outcomes) != 1 || outcomes[0] != test.writeError || !writer.WriterReplaceable() {
				t.Fatalf("first payload outcomes = %v, want one %v and a released writer", outcomes, test.writeError)
			}
		})
	}
}

type setupProtocolCarrier struct {
	net.Conn
	err           error
	failFirstOnly bool
	writes        int
}

func (c *setupProtocolCarrier) Write(payload []byte) (int, error) {
	c.writes++
	if c.err != nil && (!c.failFirstOnly || c.writes == 1) {
		return 0, c.err
	}
	return len(payload), nil
}

func TestRuntimeProtocolSetupObservesFirstWriteWithoutExposingCarrier(t *testing.T) {
	const userID = "00000000-0000-0000-0000-000000000001"
	vmessClient, err := vm.NewClient(userID, "zero", 0)
	if err != nil {
		t.Fatal(err)
	}
	vlessClient, err := vl.NewClient(userID, "", log.NewNOPFactory().Logger())
	if err != nil {
		t.Fatal(err)
	}
	writeFailure := errors.New("protocol carrier write failed")
	for _, protocol := range []string{"VLESS UDP", "VMess UDP", "VMess XUDP", "VLESS TCP"} {
		for _, test := range []struct {
			name            string
			writeErr        error
			cancel          bool
			wantOK, wantErr int64
		}{
			{name: "success", wantOK: 1},
			{name: "failure", writeErr: writeFailure, wantErr: 1},
			{name: "cancel-before-payload", cancel: true},
		} {
			t.Run(protocol+"/"+test.name, func(t *testing.T) {
				wire, peer := net.Pipe()
				defer peer.Close()
				carrier := &setupProtocolCarrier{Conn: wire, err: test.writeErr, failFirstOnly: protocol == "VLESS UDP" && test.writeErr != nil}
				parent, fence := out.WrapRuntimeOwnedConn(carrier)
				defer fence.RuntimeCloseAndWait()
				metadata := routedSetupMetadata("127.0.0.1:53")
				var connection any
				switch protocol {
				case "VLESS UDP":
					packet, dialErr := vlessClient.DialEarlyPacketConn(parent, metadata.Destination)
					if dialErr != nil {
						t.Fatal(dialErr)
					}
					connection = out.PreserveRuntimePacketConnClose(packet, parent)
				case "VMess UDP":
					connection = out.PreserveRuntimePacketConnClose(vmessClient.DialEarlyPacketConn(parent, metadata.Destination), parent)
				case "VMess XUDP":
					connection = out.PreserveRuntimePacketConnClose(vmessClient.DialEarlyXUDPPacketConn(parent, metadata.Destination), parent)
				case "VLESS TCP":
					stream, dialErr := vlessClient.DialEarlyConn(parent, metadata.Destination)
					if dialErr != nil {
						t.Fatal(dialErr)
					}
					connection = out.PreserveRuntimeConnClose(stream, parent)
				}
				wait, known := out.RuntimeConnectionCloseWaiter(connection.(io.Closer))
				if !known || N.NeedHandshakeForWriteAny(connection) {
					t.Fatal("accounting must keep the original opaque carrier and handshake behavior")
				}
				defer wait()
				manager := finalManager()
				manager.trafficStats = trafficcontrol.NewManager()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				report := manager.recordOrDeferConnectionSetup(ctx, &metadata, connection)
				if report == nil {
					t.Fatal("the protocol had not sent its request yet")
				}
				if success, failed := manager.trafficStats.ConnectionSetupTotals(); success != 0 || failed != 0 {
					t.Fatalf("outcome recorded before first write: (%d, %d)", success, failed)
				}
				packetCount, payload := 1, "payload"
				if test.cancel {
					cancel()
					packetCount, payload = 0, ""
				}
				var copyErr error
				switch conn := connection.(type) {
				case net.PacketConn:
					writer := &packetSetupWriter{PacketWriter: bufio.NewPacketConn(conn), firstWriteSetup: firstWriteSetup{report: report}}
					_, copyErr = bufio.CopyPacket(writer, &setupPacketReader{remaining: packetCount})
				case net.Conn:
					writer := &streamSetupWriter{ExtendedWriter: bufio.NewExtendedWriter(conn), firstWriteSetup: firstWriteSetup{report: report}}
					_, copyErr = bufio.Copy(writer, strings.NewReader(payload))
				}
				if carrier.failFirstOnly {
					pending := out.ConnectionWriteSetupPending(connection)
					if !errors.Is(copyErr, test.writeErr) || carrier.writes != 1 || !pending {
						t.Errorf("failed VLESS header: copy error = %v, carrier writes = %d, header pending = %v", copyErr, carrier.writes, pending)
					}
				}
				success, failed := manager.trafficStats.ConnectionSetupTotals()
				if success != test.wantOK || failed != test.wantErr {
					t.Fatalf("first write outcomes = (%d, %d), want (%d, %d)", success, failed, test.wantOK, test.wantErr)
				}
			})
		}
	}
}

type finalHalfSource struct {
	net.Conn
	eof <-chan struct{}
}

func (c *finalHalfSource) Read([]byte) (int, error) { <-c.eof; return 0, io.EOF }

type finalHalfRemote struct {
	net.Conn
	closedWrite chan struct{}
	once        sync.Once
}

func (c *finalHalfRemote) CloseWrite() error { c.once.Do(func() { close(c.closedWrite) }); return nil }

func TestFinalLogicalFlowActualHalfCloseKeepsDownload(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	incoming, client := net.Pipe()
	defer incoming.Close()
	defer client.Close()
	eof := make(chan struct{})
	remote := &finalHalfRemote{Conn: raw, closedWrite: make(chan struct{})}
	source := &finalHalfSource{Conn: incoming, eof: eof}
	manager := NewConnectionManager(context.Background(), log.NewNOPFactory().Logger())
	manager.NewConnection(context.Background(), finalVirtualDialer{conn: remote}, source, adapter.InboundContext{Destination: M.ParseSocksaddr("half.invalid:443")}, nil)
	close(eof)
	managerAwait(t, remote.closedWrite)
	wrote := make(chan error, 1)
	go func() { _, err := peer.Write([]byte("reply-after-upload-EOF")); wrote <- err }()
	client.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, len("reply-after-upload-EOF"))
	if _, err := io.ReadFull(client, b); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if string(b) != "reply-after-upload-EOF" {
		t.Fatal("half-close reply changed")
	}
	manager.access.Lock()
	n := len(manager.flows)
	manager.access.Unlock()
	if n != 1 {
		t.Fatal("first direction removed live download flow")
	}
	manager.StopFinal()
	if err := finalAwaitClose(t, manager); err != nil {
		t.Fatal(err)
	}
}

func finalTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.AcceptTCP()
	if err != nil {
		client.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return server, client
}

func TestFinalLogicalFlowRealTCPCloseRace(t *testing.T) {
	for range 20 {
		socket, peer := finalTCPPair(t)
		m := finalManager()
		_, _, setup := finalFlow(t, m, socket)
		done := make(chan struct{})
		go func() { _ = socket.Close(); close(done) }()
		m.StopFinal()
		setup()
		managerAwait(t, done)
		if err := finalAwaitClose(t, m); err != nil {
			t.Fatal(err)
		}
		peer.Close()
	}
}

// Copy loops and the final shutdown close the same TLS conn concurrently, and
// crypto/tls reports net.ErrClosed to the later Close call.
func TestFinalLogicalFlowTLSCloseRace(t *testing.T) {
	for range 20 {
		incoming, client := net.Pipe()
		remote, server := net.Pipe()
		m := finalManager()
		m.NewConnection(context.Background(), finalVirtualDialer{conn: remote}, tls.Server(incoming, &tls.Config{}), adapter.InboundContext{Destination: M.ParseSocksaddr("tls.invalid:443")}, nil)
		m.StopFinal()
		if err := finalAwaitClose(t, m); err != nil {
			t.Fatal(err)
		}
		client.Close()
		server.Close()
	}
}

func TestFinalLogicalFlowRealTCPHalfClose(t *testing.T) {
	incoming, client := finalTCPPair(t)
	remote, server := finalTCPPair(t)
	m := finalManager()
	m.NewConnection(context.Background(), finalVirtualDialer{conn: remote}, incoming, adapter.InboundContext{Destination: M.ParseSocksaddr("half.invalid:443")}, nil)
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := server.Read(one[:]); err != io.EOF {
		t.Fatalf("expected actual TCP shutdown EOF: %v", err)
	}
	if _, err := server.Write([]byte("TCP-half-open-reply")); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, len("TCP-half-open-reply"))
	if _, err := io.ReadFull(client, b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "TCP-half-open-reply" {
		t.Fatal("real half-close reply changed")
	}
	m.access.Lock()
	live := len(m.flows)
	m.access.Unlock()
	if live != 1 {
		t.Fatal("real TCP first EOF discarded flow")
	}
	m.StopFinal()
	if err := finalAwaitClose(t, m); err != nil {
		t.Fatal(err)
	}
}

func TestFinalLogicalFlowListenerSocksRuntimeCompletion(t *testing.T) {
	for range 20 {
		socket, _ := finalTCPPair(t)
		var releases atomic.Int32
		carrier := out.WrapRuntimeConn(context.Background(), func() { releases.Add(1) }, socket)
		ctx := out.ContextWithRuntimeInboundClose(context.Background(), carrier)
		lazy := socks.NewLazyConn(carrier, 5)
		var callbacks atomic.Int32
		var once sync.Once
		top := &runtimeConn{Conn: lazy, finish: func(error) { once.Do(func() { callbacks.Add(1) }) }}
		m := finalManager()
		_, _, setup, err := m.reserveFlow(ctx, top)
		if err != nil {
			t.Fatal(err)
		}
		raced := make(chan struct{})
		go func() { _ = top.Close(); close(raced) }()
		m.StopFinal()
		setup()
		managerAwait(t, raced)
		if err = finalAwaitClose(t, m); err != nil {
			t.Fatal(err)
		}
		if callbacks.Load() != 1 || releases.Load() != 1 {
			t.Fatal("actual listener/SOCKS/runtime closure tail lost")
		}
	}
}

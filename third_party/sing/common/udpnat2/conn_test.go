package udpnat

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestAssociationRoutesAndExpiresDestinationsIndependently(t *testing.T) {
	handler := make(testConnectionHandler, 2)
	source := M.ParseSocksaddr("127.0.0.1:51000")
	relay := M.ParseSocksaddr("127.0.0.1:1080")
	a, b := M.ParseSocksaddr("a.test:443"), M.ParseSocksaddr("b.test:443")
	service := NewAssociation(handler, testPrepare(testPacketWriter{}), time.Second, relay)
	defer service.Purge()
	send := func(dst M.Socksaddr) { service.NewPacket([][]byte{{1}}, source, dst, nil) }
	next := func() N.PacketConn {
		select {
		case c := <-handler:
			if c.LocalAddr() != relay {
				t.Fatal("lost the relay address")
			}
			return c
		case <-time.After(time.Second):
			t.Fatal("destination not dispatched")
			return nil
		}
	}
	send(a)
	first := next()
	send(b)
	second := next()
	buffer := buf.NewPacket()
	defer buffer.Release()
	if dst, err := first.ReadPacket(buffer); err != nil || dst != a {
		t.Fatalf("first packet: %v %v", dst, err)
	}
	// A sniff deadline must not be overwritten by the longer relay timeout.
	_ = first.SetReadDeadline(time.Now())
	if _, err := first.ReadPacket(buffer); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("sniff: %v", err)
	}
	ctx, timed := canceler.NewPacketConn(context.Background(), first, 10*time.Millisecond)
	if _, err := timed.ReadPacket(buffer); !errors.Is(err, os.ErrDeadlineExceeded) || ctx.Err() == nil {
		t.Fatalf("route timeout: %v, context %v", err, ctx.Err())
	}
	timed.Close()
	send(a)
	replacement := next()
	if err := first.WritePacket(buf.As([]byte{1}), a); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired destination wrote to the association: %v", err)
	}
	send(b)
	for _, c := range []N.PacketConn{replacement, second, second} {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buffer.Reset()
		dst, err := c.ReadPacket(buffer)
		if err != nil || c == second && dst != b || c == replacement && dst != a {
			t.Fatalf("unexpected destination %v: %v", dst, err)
		}
	}
	// Downlink alone on B must also retire idle A.
	if !service.cache.UpdateLifetime(a, replacement.(*natConn), -time.Millisecond) {
		t.Fatal("replacement not cached")
	}
	if err := second.WritePacket(buf.As([]byte{1}), b); err != nil {
		t.Fatal(err)
	}
	select {
	case <-replacement.(*natConn).doneChan:
	default:
		t.Fatal("idle target survived sibling traffic")
	}
	held := true
	second.(*natConn).SetSocketOwnerCheck(func() bool { return held })
	send(b)
	buffer.Reset()
	if dst, err := second.ReadPacket(buffer); err != nil || dst != b {
		t.Fatalf("unchanged owner lost its route: %v %v", dst, err)
	}
	held = false
	send(b)
	if next() == second {
		t.Fatal("reused a destination after its socket changed hands")
	}
	if err := second.WritePacket(buf.As([]byte{1}), b); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired owner wrote to the association: %v", err)
	}
}

func TestAssociationSharesSessionsByKey(t *testing.T) {
	handler := make(testConnectionHandler, 4)
	source := M.ParseSocksaddr("127.0.0.1:51000")
	a, b, c := M.ParseSocksaddr("192.0.2.1:1"), M.ParseSocksaddr("192.0.2.2:2"), M.ParseSocksaddr("192.0.2.3:3")
	service := NewAssociation(handler, testPrepare(testPacketWriter{}), time.Second, M.ParseSocksaddr("127.0.0.1:1080"))
	defer service.Purge()
	send := func(dst M.Socksaddr, payload byte) { service.NewPacket([][]byte{{payload}}, source, dst, nil) }
	next := func() *natConn {
		t.Helper()
		select {
		case conn := <-handler:
			return conn.(*natConn)
		case <-time.After(time.Second):
			t.Fatal("destination not dispatched")
			return nil
		}
	}
	read := func(conn *natConn, dst M.Socksaddr, payload byte) {
		t.Helper()
		buffer := buf.NewPacket()
		defer buffer.Release()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		got, err := conn.ReadPacket(buffer)
		if err != nil || got != dst || buffer.Len() != 1 || buffer.Byte(0) != payload {
			t.Fatalf("got %v %v (%v), want %v %v", got, buffer.Bytes(), err, dst, payload)
		}
	}
	join := func(conn *natConn, key any, want bool, packets ...*N.PacketBuffer) {
		t.Helper()
		if joined, _ := conn.JoinSession(key, packets); joined != want {
			t.Fatalf("joined = %v", joined)
		}
		if want {
			conn.Close()
		}
	}
	send(a, 1)
	first := next()
	join(first, "x", false)
	send(b, 2)
	second := next()
	// Full-size sniff buffers must fit the queue of a session still dialing.
	var sniffed []*N.PacketBuffer
	for payload := byte(10); payload < 20; payload++ {
		buffer := buf.NewPacket()
		_ = buffer.WriteByte(payload)
		packet := N.NewPacketBuffer()
		*packet = N.PacketBuffer{Buffer: buffer, Destination: b}
		sniffed = append(sniffed, packet)
	}
	join(second, "x", true, sniffed...)
	send(b, 3)
	send(a, 4)
	read(first, a, 1)
	for payload := byte(10); payload < 20; payload++ {
		read(first, b, payload)
	}
	read(first, b, 2)
	read(first, b, 3)
	read(first, a, 4)
	send(c, 5)
	other := next()
	join(other, "y", false)
	read(other, c, 5)

	// A joined target expires alone, but its traffic keeps the session alive.
	service.cache.UpdateLifetime(a, first, 20*time.Millisecond)
	send(b, 6)
	time.Sleep(30 * time.Millisecond)
	service.PurgeExpired()
	service.cache.UpdateLifetime(b, second, -time.Millisecond)
	service.PurgeExpired()
	if service.cache.Contains(b) {
		t.Fatal("joined target did not expire")
	}
	read(first, b, 6)
	send(b, 7)
	second = next()
	join(second, "x", true)
	read(first, b, 7)

	// A new owner retires the session for every target that uses it.
	second.SetSocketOwnerCheck(func() bool { return false })
	send(b, 8)
	third := next()
	if err := first.WritePacket(buf.As([]byte{1}), b); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old owner's reply passed the new session: %v", err)
	}
	join(third, "x", false)
	read(third, b, 8)
	send(a, 9)
	join(next(), "x", true)
	read(third, a, 9)
	third.SetSocketOwnerCheck(func() bool { return false })
	service.cache.Remove(a)
	send(a, 10)
	fourth := next()
	join(fourth, "x", false)
	read(fourth, a, 10)
	select {
	case <-third.doneChan:
	default:
		t.Fatal("joined a session of the previous owner")
	}

	// The end of the association releases the sessions and its registry.
	late := c
	late.Port++
	send(late, 11)
	pending := next()
	service.Purge()
	join(pending, "x", false)
	if len(service.shared) != 0 || service.queueBytes.Load() != 0 {
		t.Fatalf("association retained %d sessions, %d bytes", len(service.shared), service.queueBytes.Load())
	}
}

type joinHandler struct {
	group   sync.WaitGroup
	packets chan uint32
	retire  func(payload uint32) bool
}

func (h *joinHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.group.Add(1)
	defer h.group.Done()
	defer onClose(nil)
	defer conn.Close()
	buffer := buf.NewPacket()
	if _, err := conn.ReadPacket(buffer); err != nil {
		buffer.Release()
		return
	}
	packet := N.NewPacketBuffer()
	*packet = N.PacketBuffer{Buffer: buffer, Destination: destination}
	if joined, _ := conn.(*natConn).JoinSession(destination.Port%2, []*N.PacketBuffer{packet}); joined {
		return
	}
	for err := error(nil); err == nil; _, err = conn.ReadPacket(buffer) {
		payload := binary.BigEndian.Uint32(buffer.Bytes())
		h.packets <- payload
		_ = conn.WritePacket(buf.As([]byte{1}), destination)
		buffer.Reset()
		if h.retire(payload) {
			break
		}
	}
	N.ReleaseMultiPacketBuffer([]*N.PacketBuffer{packet})
}

// Targets arrive, join and keep sending concurrently. Without retirement every
// packet must arrive once. Retiring sessions may lose what they had queued.
func TestAssociationJoinsConcurrently(t *testing.T) {
	const targets, rounds = 64, 50
	for _, retiring := range []bool{false, true} {
		handler := &joinHandler{packets: make(chan uint32, targets*rounds), retire: func(payload uint32) bool { return retiring && payload%37 == 0 }}
		var released sync.WaitGroup
		service := NewAssociation(handler, func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			released.Add(1)
			return true, context.Background(), testPacketWriter{}, func(error) { released.Done() }
		}, time.Minute, M.ParseSocksaddr("127.0.0.1:1080"))
		for payload := range uint32(targets * rounds) {
			destination := M.SocksaddrFrom(netip.MustParseAddr("192.0.2.1"), uint16(1+payload%targets))
			service.NewPacket([][]byte{binary.BigEndian.AppendUint32(nil, payload)}, M.Socksaddr{}, destination, nil)
		}
		seen := make(map[uint32]bool)
		timeout := time.After(10 * time.Second)
		for !retiring && len(seen) < targets*rounds {
			select {
			case payload := <-handler.packets:
				if seen[payload] {
					t.Fatalf("packet %d delivered twice", payload)
				}
				seen[payload] = true
			case <-timeout:
				t.Fatalf("%d of %d packets arrived", len(seen), targets*rounds)
			}
		}
		service.Purge()
		released.Wait()
		handler.group.Wait()
		if len(service.shared) != 0 || service.queueBytes.Load() != 0 || service.starting.Load() < 0 {
			t.Fatalf("association retained %d sessions, %d bytes", len(service.shared), service.queueBytes.Load())
		}
	}
}

func TestNatConnPacketBatchReadWaiter(t *testing.T) {
	t.Parallel()

	handler := make(testConnectionHandler, 1)
	service := New(handler, testPrepare(testPacketWriter{}), time.Minute, false)
	source := M.ParseSocksaddr("10.0.0.1:1000")
	service.NewPacket([][]byte{[]byte("a")}, source, M.ParseSocksaddr("1.1.1.1:53"), nil)
	service.NewPacket([][]byte{[]byte("bb")}, source, M.ParseSocksaddr("2.2.2.2:53"), nil)
	service.NewPacket([][]byte{[]byte("ccc")}, source, M.ParseSocksaddr("3.3.3.3:53"), nil)
	conn := <-handler
	if joined, shareable := conn.(*natConn).JoinSession("x", nil); joined || shareable {
		t.Fatal("a session outside an association was shared")
	}

	readWaiter, created := bufio.CreatePacketBatchReadWaiter(conn)
	if !created {
		t.Fatal("CreatePacketBatchReadWaiter returned false")
	}
	readWaiter.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 2})
	buffers, destinations, err := readWaiter.WaitReadPackets()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(buffers)
	if len(buffers) != 2 {
		t.Fatalf("batch size mismatch: %d", len(buffers))
	}
	if string(buffers[0].Bytes()) != "a" || string(buffers[1].Bytes()) != "bb" {
		t.Fatalf("unexpected buffers: %q %q", buffers[0].Bytes(), buffers[1].Bytes())
	}
	if destinations[0] != M.ParseSocksaddr("1.1.1.1:53") || destinations[1] != M.ParseSocksaddr("2.2.2.2:53") {
		t.Fatalf("unexpected destinations: %v", destinations)
	}
}

func TestNatConnPacketBatchWriterCreator(t *testing.T) {
	t.Parallel()

	writer := &testPacketBatchWriter{}
	handler := make(testConnectionHandler, 1)
	service := New(handler, testPrepare(writer), time.Minute, false)
	service.NewPacket([][]byte{[]byte("a")}, M.ParseSocksaddr("10.0.0.1:1000"), M.ParseSocksaddr("1.1.1.1:53"), nil)
	conn := <-handler
	batchWriter, created := bufio.CreatePacketBatchWriter(conn)
	if !created {
		t.Fatal("CreatePacketBatchWriter returned false")
	}
	err := batchWriter.WritePacketBatch([]*buf.Buffer{
		buf.As([]byte("a")).ToOwned(),
		buf.As([]byte("bb")).ToOwned(),
	}, []M.Socksaddr{
		M.ParseSocksaddr("1.1.1.1:53"),
		M.ParseSocksaddr("2.2.2.2:53"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if writer.count != 2 {
		t.Fatalf("unexpected write count: %d", writer.count)
	}
}

type testConnectionHandler chan N.PacketConn

func (h testConnectionHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h <- conn
}

func testPrepare(writer N.PacketWriter) PrepareFunc {
	return func(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		return true, context.Background(), writer, nil
	}
}

type testPacketWriter struct{}

func (testPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer.Release()
	return nil
}

type testPacketBatchWriter struct {
	count int
}

func (w *testPacketBatchWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	buffer.Release()
	w.count++
	return nil
}

func (w *testPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	defer buf.ReleaseMulti(buffers)
	w.count += len(buffers)
	return nil
}

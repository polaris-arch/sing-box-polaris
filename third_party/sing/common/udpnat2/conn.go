package udpnat

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

type Conn interface {
	N.PacketConn
	SetHandler(handler N.UDPHandlerEx)
	canceler.PacketConn
}

var _ Conn = (*natConn)(nil)
var (
	_ N.PacketBatchReadWaitCreator = (*natConn)(nil)
	_ N.PacketBatchWriteCreator    = (*natConn)(nil)
	_ N.PacketBatchWriter          = (*natPacketBatchWriter)(nil)
)

type natConn struct {
	service         *Service
	writer          N.PacketWriter
	key             M.Socksaddr
	cancel          context.CancelFunc
	socketOwner     atomic.Pointer[func() bool]
	shared          atomic.Pointer[natConn]
	sharedKey       any // guarded by service.sharedAccess
	handlerAccess   sync.RWMutex
	handler         N.UDPHandlerEx
	readWaitOptions N.ReadWaitOptions
	queueAccess     sync.Mutex
	queue           []N.PacketBuffer
	queueHead       int
	queueBytes      int
	queueClosed     bool
	queueSignal     chan struct{}
	closeOnce       sync.Once
	doneChan        chan struct{}
	readDeadline    pipe.Deadline
}

// Routing runs concurrently with the association's packet reader.
func (c *natConn) SetSocketOwnerCheck(valid func() bool) {
	c.socketOwner.Store(&valid)
}

// carrier is the session that relays this target's packets.
func (c *natConn) carrier() *natConn {
	if session := c.shared.Load(); session != nil {
		return session
	}
	return c
}

// JoinSession moves this target and its packets to the association's live
// session for key. If there is none, c is shareable and later targets join it.
func (c *natConn) JoinSession(key any, packets []*N.PacketBuffer) (joined, shareable bool) {
	s := c.service
	if s.relayAddr == nil {
		return false, false
	}
	s.sharedAccess.Lock()
	session := s.shared[key]
	s.sharedAccess.Unlock()
	if session != nil {
		// Keep this outside the locks: Close can run under the cache lock.
		valid := session.socketOwner.Load()
		if valid != nil && !(*valid)() || !s.cache.UpdateLifetime(session.key, session, s.relayTimeout) {
			session.Close()
		}
	}
	s.sharedAccess.Lock()
	defer s.sharedAccess.Unlock()
	c.queueAccess.Lock()
	defer c.queueAccess.Unlock()
	if c.queueClosed {
		return false, false
	}
	if session = s.shared[key]; session != nil {
		session.queueAccess.Lock()
		defer session.queueAccess.Unlock()
		if !session.queueClosed {
			for _, packet := range packets {
				// A few full-size sniff buffers would exhaust the queue limit.
				buffer := buf.NewSize(packet.Buffer.Len())
				buffer.Write(packet.Buffer.Bytes())
				session.enqueueLocked(buffer, packet.Destination)
			}
			N.ReleaseMultiPacketBuffer(packets)
			for c.queueHead < len(c.queue) {
				packet := c.dequeueLocked()
				session.enqueueLocked(packet.Buffer, packet.Destination)
			}
			c.shared.Store(session)
			return true, true
		}
	}
	s.shared[key] = c
	c.sharedKey = key
	return false, true
}

func (c *natConn) newPacket(bufferSlices [][]byte, destination M.Socksaddr) {
	var dataLen int
	for _, bufferSlice := range bufferSlices {
		dataLen += len(bufferSlice)
	}
	c.handlerAccess.RLock()
	handler := c.handler
	buffer := c.readWaitOptions.NewBufferSize(dataLen)
	for _, bufferSlice := range bufferSlices {
		buffer.Write(bufferSlice)
	}
	c.readWaitOptions.PostReturn(buffer)
	if handler == nil {
		c.enqueue(buffer, destination)
	}
	c.handlerAccess.RUnlock()
	if handler != nil {
		handler.NewPacketEx(buffer, destination)
	}
}

func (c *natConn) enqueue(buffer *buf.Buffer, destination M.Socksaddr) {
	c.queueAccess.Lock()
	if session := c.carrier(); session != c {
		c.queueAccess.Unlock()
		session.enqueue(buffer, destination)
		return
	}
	defer c.queueAccess.Unlock()
	c.enqueueLocked(buffer, destination)
}

func (c *natConn) enqueueLocked(buffer *buf.Buffer, destination M.Socksaddr) {
	size := buffer.Cap() + queuedPacketOverhead
	if c.queueClosed || c.queueBytes > 0 && c.queueBytes+size > sessionQueueBytes || !c.service.reserveQueue(size) {
		buffer.Release()
		return
	}
	if c.queueHead > 0 && len(c.queue) == cap(c.queue) && c.queueHead*2 >= len(c.queue) {
		remaining := copy(c.queue, c.queue[c.queueHead:])
		clear(c.queue[remaining:])
		c.queue = c.queue[:remaining]
		c.queueHead = 0
	}
	c.queue = append(c.queue, N.PacketBuffer{Buffer: buffer, Destination: destination})
	c.queueBytes += size
	select {
	case c.queueSignal <- struct{}{}:
	default:
	}
}

func (c *natConn) dequeueLocked() N.PacketBuffer {
	packet := c.queue[c.queueHead]
	c.queue[c.queueHead] = N.PacketBuffer{}
	c.queueHead++
	if c.queueHead == len(c.queue) {
		if cap(c.queue) > 256 {
			c.queue = nil
		} else {
			c.queue = c.queue[:0]
		}
		c.queueHead = 0
	}
	size := packet.Buffer.Cap() + queuedPacketOverhead
	c.queueBytes -= size
	c.service.queueBytes.Add(-int64(size))
	return packet
}

func (c *natConn) lockQueue() error {
	for {
		c.queueAccess.Lock()
		if c.queueHead < len(c.queue) {
			return nil
		}
		c.queueAccess.Unlock()
		select {
		case <-c.queueSignal:
		case <-c.doneChan:
			return io.ErrClosedPipe
		case <-c.readDeadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

func (c *natConn) ReadPacket(buffer *buf.Buffer) (addr M.Socksaddr, err error) {
	err = c.lockQueue()
	if err != nil {
		return
	}
	packet := c.dequeueLocked()
	c.queueAccess.Unlock()
	_, err = buffer.ReadOnceFrom(packet.Buffer)
	packet.Buffer.Release()
	return packet.Destination, err
}

func (c *natConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.service.relayAddr != nil {
		// A late reply must not use the relay or refresh a replacement flow.
		c.service.cache.PurgeExpired()
		// Order a new session's replies after the old one's last in-flight
		// write. The relay socket serializes writes anyway.
		c.service.relayWrite.Lock()
		defer c.service.relayWrite.Unlock()
		select {
		case <-c.doneChan:
			buffer.Release()
			return net.ErrClosed
		default:
		}
		if !c.service.cache.UpdateLifetime(c.key, c, c.service.relayTimeout) {
			buffer.Release()
			return net.ErrClosed
		}
		return c.writer.WritePacket(buffer, destination)
	}
	err := c.writer.WritePacket(buffer, destination)
	if err == nil {
		c.service.cache.GetAndRefresh(c.key)
	}
	return err
}

func (c *natConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if c.service.relayAddr != nil {
		return nil, false
	}
	writer, created := bufio.CreatePacketBatchWriter(c.writer)
	if !created {
		return nil, false
	}
	return &natPacketBatchWriter{conn: c, writer: writer}, true
}

type natPacketBatchWriter struct {
	conn   *natConn
	writer N.PacketBatchWriter
}

func (w *natPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	err := w.writer.WritePacketBatch(buffers, destinations)
	if err == nil {
		w.conn.service.cache.GetAndRefresh(w.conn.key)
	}
	return err
}

func (w *natPacketBatchWriter) Upstream() any {
	return w.conn
}

func (c *natConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.handlerAccess.Lock()
	defer c.handlerAccess.Unlock()
	c.readWaitOptions = options
	return false
}

func (c *natConn) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	err = c.lockQueue()
	if err != nil {
		return
	}
	packet := c.dequeueLocked()
	c.queueAccess.Unlock()
	return c.readWaitOptions.Copy(packet.Buffer), packet.Destination, nil
}

func (c *natConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return c, true
}

func (c *natConn) WaitReadPackets() (buffers []*buf.Buffer, destinations []M.Socksaddr, err error) {
	err = c.lockQueue()
	if err != nil {
		return
	}
	count := min(max(c.readWaitOptions.BatchSize, 1), len(c.queue)-c.queueHead)
	buffers = make([]*buf.Buffer, count)
	destinations = make([]M.Socksaddr, count)
	for index := range buffers {
		packet := c.dequeueLocked()
		buffers[index] = packet.Buffer
		destinations[index] = packet.Destination
	}
	c.queueAccess.Unlock()
	for index, buffer := range buffers {
		buffers[index] = c.readWaitOptions.Copy(buffer)
	}
	return
}

func (c *natConn) SetHandler(handler N.UDPHandlerEx) {
	c.handlerAccess.Lock()
	c.handler = handler
	c.readWaitOptions = N.NewReadWaitOptions(nil, handler)
	c.handlerAccess.Unlock()
	for _, packet := range c.drainQueue(false) {
		handler.NewPacketEx(packet.Buffer, packet.Destination)
	}
}

func (c *natConn) drainQueue(closeQueue bool) []N.PacketBuffer {
	c.queueAccess.Lock()
	defer c.queueAccess.Unlock()
	if closeQueue {
		c.queueClosed = true
	}
	packets := make([]N.PacketBuffer, 0, len(c.queue)-c.queueHead)
	for c.queueHead < len(c.queue) {
		packets = append(packets, c.dequeueLocked())
	}
	return packets
}

func (c *natConn) Timeout() time.Duration {
	rawConn, lifetime, loaded := c.service.cache.PeekWithLifetime(c.key)
	if !loaded || rawConn != c {
		return 0
	}
	return time.Until(lifetime)
}

func (c *natConn) SetTimeout(timeout time.Duration) bool {
	// The association owns its idle budget. Let the route's canceler
	// enforce a shorter timeout after sniffing, not during it.
	if c.service.relayAddr != nil {
		return false
	}
	return c.service.cache.UpdateLifetime(c.key, c, timeout)
}

func (c *natConn) Close() error {
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		// Refuse packets and JoinSession before reporting the close.
		for _, packet := range c.drainQueue(true) {
			packet.Buffer.Release()
		}
		close(c.doneChan)
		c.readDeadline.Set(time.Time{})
		if s := c.service; s.relayAddr != nil {
			s.sharedAccess.Lock()
			if s.shared[c.sharedKey] == c {
				delete(s.shared, c.sharedKey)
			}
			s.sharedAccess.Unlock()
		}
		common.Close(c.handler)
	})
	return nil
}

func (c *natConn) LocalAddr() net.Addr {
	if c.service.relayAddr != nil {
		return c.service.relayAddr
	}
	return c.key
}

func (c *natConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *natConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *natConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *natConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *natConn) Upstream() any {
	return c.writer
}

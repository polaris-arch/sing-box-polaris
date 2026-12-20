package udpnat

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

const sessionCapacity = 1024

type Service struct {
	cache        *freelru.Cache[M.Socksaddr, *natConn]
	relayAddr    net.Addr
	relayTimeout time.Duration
	starting     atomic.Int32
	handler      N.UDPConnectionHandlerEx
	prepare      PrepareFunc
	queueBytes   atomic.Int64
	relayWrite   sync.Mutex
	sharedAccess sync.Mutex
	shared       map[any]*natConn
}

type PrepareFunc func(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc)

func New(handler N.UDPConnectionHandlerEx, prepare PrepareFunc, timeout time.Duration, shared bool) *Service {
	if timeout == 0 {
		panic("invalid timeout")
	}
	return newService(handler, prepare, timeout, shared)
}

func newService(handler N.UDPConnectionHandlerEx, prepare PrepareFunc, timeout time.Duration, shared bool) *Service {
	cache := common.Must1(freelru.New[M.Socksaddr, *natConn](sessionCapacity, maphash.NewHasher[M.Socksaddr]().Hash32, shared))
	cache.SetLifetime(timeout)
	cache.SetHealthCheck(func(_ M.Socksaddr, conn *natConn) bool {
		select {
		case <-conn.carrier().doneChan:
			return false
		default:
			return true
		}
	})
	cache.SetOnEvict(func(_ M.Socksaddr, conn *natConn) {
		conn.Close()
	})
	return &Service{
		cache:   cache,
		handler: handler,
		prepare: prepare,
	}
}

// NewAssociation serves one client of a UDP relay. Its destinations (including
// domain names) need separate routes, but share the same local relay address.
// Targets that resolve to one route can then share a session, see JoinSession.
func NewAssociation(handler N.UDPConnectionHandlerEx, prepare PrepareFunc, timeout time.Duration, relayAddr net.Addr) *Service {
	// SOCKS disables idle expiry for non-positive timeouts. The LRU uses zero.
	timeout = max(timeout, 0)
	s := newService(handler, prepare, timeout, false)
	s.relayAddr = relayAddr
	s.relayTimeout = timeout
	s.shared = make(map[any]*natConn)
	return s
}

func (s *Service) reserveQueue(size int) bool {
	if s.queueBytes.Add(int64(size)) > serviceQueueBytes {
		s.queueBytes.Add(-int64(size))
		return false
	}
	return true
}

func (s *Service) NewPacket(bufferSlices [][]byte, source M.Socksaddr, destination M.Socksaddr, userData any) {
	key := source
	if s.relayAddr != nil {
		key = destination
		// Check on both traffic directions. When the whole association
		// goes idle the SOCKS carrier already closes all its destinations.
		s.cache.PurgeExpired()
	}
	create := func() (*natConn, bool) {
		// The constructor runs under the cache lock. A slow dial can still
		// be unwinding after eviction, so bound outstanding starts too.
		if s.relayAddr != nil && s.starting.Load() >= sessionCapacity {
			return nil, false
		}
		ok, ctx, writer, onClose := s.prepare(source, destination, userData)
		if !ok {
			return nil, false
		}
		newConn := &natConn{
			service:      s,
			writer:       writer,
			key:          key,
			queueSignal:  make(chan struct{}, 1),
			doneChan:     make(chan struct{}),
			readDeadline: pipe.MakeDeadline(),
		}
		if s.relayAddr == nil {
			go s.handler.NewPacketConnectionEx(ctx, newConn, source, destination, onClose)
		} else {
			ctx, newConn.cancel = context.WithCancel(ctx)
			s.starting.Add(1)
			go func() {
				defer s.starting.Add(-1)
				s.handler.NewPacketConnectionEx(ctx, newConn, source, destination, onClose)
			}()
		}
		return newConn, true
	}
	conn, hit, ok := s.cache.GetAndRefreshOrAdd(key, create)
	if hit && s.relayAddr != nil {
		// The destination cache also serves replies. Keep process lookups
		// outside its lock and let the normal closed-entry check replace us.
		if valid := conn.socketOwner.Load(); valid != nil && !(*valid)() {
			// Once closed, the target can no longer join another session.
			conn.Close()
			conn.carrier().Close()
			conn, _, ok = s.cache.GetAndRefreshOrAdd(key, create)
		}
	}
	if !ok {
		return
	}
	if carrier := conn.carrier(); carrier != conn {
		// Any target keeps the shared session alive, not only its first.
		s.cache.UpdateLifetime(carrier.key, carrier, s.relayTimeout)
	}
	conn.newPacket(bufferSlices, destination)
}

func (s *Service) NewPacketBatch(buffers []*buf.Buffer, sources []M.Socksaddr, destination M.Socksaddr, userData any) {
	if len(buffers) != len(sources) {
		buf.ReleaseMulti(buffers)
		return
	}
	for index, buffer := range buffers {
		s.NewPacket([][]byte{buffer.Bytes()}, sources[index], destination, userData)
		buffer.Release()
	}
}

func (s *Service) Purge() {
	s.cache.Purge()
}

func (s *Service) PurgeExpired() {
	s.cache.PurgeExpired()
}

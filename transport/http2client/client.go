package http2client

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

type clientConn interface {
	http.RoundTripper
	Reserve() error
	Close() error
}

type Client struct {
	dial      func(ctx context.Context) (clientConn, net.Conn, error)
	boundary  *httpclient.RuntimeTransportBoundary
	access    sync.Mutex
	sessions  []*Session
	dialing   *dialOffer
	closeIdle atomic.Bool
}

type Session struct {
	client     *Client
	clientConn clientConn
	streams    int
	draining   bool
}

type dialOffer struct {
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

func NewClient(dialer N.Dialer, serverAddr M.Socksaddr, transport *http.Transport) *Client {
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetUnencryptedHTTP2(true)
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, serverAddr)
	}
	client := newClient(func(ctx context.Context) (clientConn, net.Conn, error) {
		conn, err := transport.NewClientConn(ctx, "http", serverAddr.String())
		if err != nil {
			return nil, nil, err
		}
		return conn, nil, nil
	})
	client.boundary.BindHTTP1(transport)
	return client
}

type DialFunc func(ctx context.Context) (conn net.Conn, isHTTP2 bool, err error)

func NewTunnelClient(config *http.HTTP2Config, dial DialFunc) (*Client, error) {
	newConn, err := newTunnelTransport(&http.Transport{HTTP2: config, DisableCompression: true})
	if err != nil {
		return nil, err
	}
	var client *Client
	client = newClient(func(ctx context.Context) (clientConn, net.Conn, error) {
		var isHTTP2 bool
		conn, err := client.boundary.Dial(ctx, func(ctx context.Context) (net.Conn, error) {
			conn, negotiated, err := dial(ctx)
			isHTTP2 = negotiated
			return conn, err
		})
		if err != nil || !isHTTP2 {
			return nil, conn, err
		}
		stop := joinedAfterFunc(ctx, func() { client.closeResource(conn.Close) })
		clientConn, err := newConn(conn)
		stopped := stop()
		if err != nil {
			client.closeResource(conn.Close)
			return nil, nil, E.Cause(err, "create HTTP/2 connection")
		}
		if !stopped {
			client.closeResource(clientConn.Close)
			return nil, nil, ctx.Err()
		}
		return clientConn, nil, nil
	})
	return client, nil
}

func newClient(dial func(context.Context) (clientConn, net.Conn, error)) *Client {
	c := &Client{dial: dial}
	c.boundary = httpclient.NewRuntimeTransportBoundary(c.reset)
	return c
}

func (c *Client) Acquire(ctx context.Context) (*Session, net.Conn, error) {
	leave, err := c.boundary.Acquire()
	if err != nil {
		return nil, nil, err
	}
	defer leave()
	for {
		c.access.Lock()
		var reserved *Session
		var idle []*Session
		c.sessions = slices.DeleteFunc(c.sessions, func(session *Session) bool {
			if reserved != nil {
				return false
			}
			if !session.draining && session.clientConn.Reserve() == nil {
				reserved = session
				return false
			}
			if session.streams > 0 {
				return false
			}
			idle = append(idle, session)
			return true
		})
		if reserved != nil {
			reserved.streams++
			c.access.Unlock()
			c.closeSessions(idle)
			return reserved, nil, nil
		}
		offer := c.dialing
		if offer == nil {
			dialCtx, cancel := context.WithCancel(ctx)
			offer = &dialOffer{done: make(chan struct{}), cancel: cancel}
			c.dialing = offer
			c.access.Unlock()
			c.closeSessions(idle)
			defer cancel()
			return c.dialSession(dialCtx, offer)
		}
		c.access.Unlock()
		c.closeSessions(idle)
		select {
		case <-offer.done:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		if offer.err != nil {
			return nil, nil, offer.err
		}
	}
}

func (c *Client) dialSession(ctx context.Context, offer *dialOffer) (*Session, net.Conn, error) {
	defer close(offer.done)
	dialCtx, release, err := c.boundary.BeginDial(adapter.ContextForMultiplexSession(ctx))
	if err != nil {
		c.access.Lock()
		if c.dialing == offer {
			c.dialing = nil
		}
		c.access.Unlock()
		return nil, nil, err
	}
	defer release()

	clientConn, conn, err := c.dial(dialCtx)
	c.access.Lock()
	current := c.dialing == offer
	if current {
		c.dialing = nil
	}
	if err == nil && current && dialCtx.Err() == nil && clientConn != nil {
		err = clientConn.Reserve()
		if err == nil {
			session := &Session{client: c, clientConn: clientConn, streams: 1}
			c.sessions = append(c.sessions, session)
			c.access.Unlock()
			return session, nil, nil
		}
	}
	if err != nil && current && dialCtx.Err() == nil && !adapter.IsOutboundForegroundSlot(err) {
		offer.err = err
	}
	c.access.Unlock()

	if err == nil && current && dialCtx.Err() == nil {
		return nil, conn, nil
	}
	if clientConn != nil {
		c.closeResource(clientConn.Close)
	}
	if conn != nil {
		c.closeResource(conn.Close)
	}
	if tls.IsRuntimeCleanupIncomplete(err) {
		c.boundary.RecordClose(err)
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if !current {
		return nil, nil, net.ErrClosed
	}
	if dialCtx.Err() != nil {
		return nil, nil, dialCtx.Err()
	}
	return nil, nil, err
}

func (c *Client) release(session *Session, keepSession bool, discardReservation bool) {
	c.access.Lock()
	session.streams--
	session.draining = session.draining || discardReservation
	var idle *Session
	if session.streams == 0 && (session.draining || !keepSession && c.closeIdle.Load()) {
		if index := slices.Index(c.sessions, session); index >= 0 {
			c.sessions = slices.Delete(c.sessions, index, index+1)
			idle = session
		}
	}
	c.access.Unlock()
	if idle != nil {
		c.closeResource(idle.clientConn.Close)
	}
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	leave, err := c.boundary.Acquire()
	if err != nil {
		return
	}
	defer leave()
	c.access.Lock()
	var idle []*Session
	c.sessions = slices.DeleteFunc(c.sessions, func(session *Session) bool {
		if session.streams != 0 {
			return false
		}
		idle = append(idle, session)
		return true
	})
	c.access.Unlock()
	c.closeSessions(idle)
}

func (c *Client) closeResource(close func() error) {
	defer func() {
		if value := recover(); value != nil {
			c.boundary.RecordClose(fmt.Errorf("HTTP/2 resource close panic: %v", value))
		}
	}()
	// A guarded carrier only requests its close here. The boundary joins it and
	// reports the actual result.
	if err := close(); err != nil && err != net.ErrClosed && err != outbound.ErrRuntimeClosePending {
		c.boundary.RecordClose(err)
	}
}

func (c *Client) closeSessions(sessions []*Session) {
	var closing sync.WaitGroup
	for _, session := range sessions {
		closing.Go(func() { c.closeResource(session.clientConn.Close) })
	}
	closing.Wait()
}

func (c *Client) reset() error {
	c.access.Lock()
	sessions, pending := c.sessions, c.dialing
	c.sessions, c.dialing = nil, nil
	c.access.Unlock()
	if pending != nil {
		pending.cancel()
	}
	c.closeSessions(sessions)
	return nil
}

func (c *Client) ResetConnections() {
	leave, err := c.boundary.Acquire()
	if err != nil {
		return
	}
	defer leave()
	_ = c.reset()
}

func (c *Client) Close() error               { return c.boundary.Close() }
func (c *Client) RuntimeCloseAndWait() error { return c.Close() }
func (c *Client) StopRuntimeOperations()     { c.boundary.StopRuntimeOperations() }

func (s *Session) newStream(ctx context.Context, request *http.Request) (*StreamConn, *http.Request) {
	keepSession := adapter.KeepSessionFromContext(ctx)
	requestBody, writer := pipe.Pipe()
	streamCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	request.Body = requestBody
	stream := &StreamConn{
		writer:      writer,
		requestBody: requestBody,
		created:     make(chan struct{}),
		cancel:      cancel,
		onClose:     func() { s.client.release(s, keepSession, false) },
	}
	return stream, request.WithContext(streamCtx)
}

func (s *Session) RoundTrip(ctx context.Context, request *http.Request) (*StreamConn, *http.Response, error) {
	stream, request := s.newStream(ctx, request)
	stop := joinedAfterFunc(ctx, stream.cancel)
	response, err := s.client.boundary.RoundTrip(request, s.clientConn.RoundTrip)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	var body io.ReadCloser
	if response != nil {
		body = response.Body
	}
	stream.setup(body, err)
	if err != nil {
		s.client.closeResource(stream.Close)
		return nil, nil, err
	}
	return stream, response, nil
}

// Open shares a single handshake budget between acquiring an HTTP/2 session
// and opening its stream. The stream itself keeps the caller's context.
func (c *Client) Open(ctx context.Context, request *http.Request, timeoutUntilRequestWritten bool) (*StreamConn, error) {
	dialCtx := ctx
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(C.TCPTimeout)
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	s, fallback, err := c.Acquire(dialCtx)
	if err != nil {
		return nil, err
	}
	if fallback != nil {
		c.closeResource(fallback.Close)
		return nil, E.New("HTTP/2 not negotiated")
	}
	workerCtx, release, err := adapter.AcquireRuntimeOperation(ctx, nil)
	if err != nil {
		s.client.release(s, false, true)
		return nil, err
	}
	leave, err := s.client.boundary.Acquire()
	if err != nil {
		release()
		s.client.release(s, false, true)
		return nil, err
	}
	stream, request := s.newStream(workerCtx, request)
	// gRPC servers may not send headers until the first response message.
	var stopTimer func() bool
	if responseTimeout := time.Until(deadline); responseTimeout <= 0 {
		stream.cancel()
		stopTimer = func() bool { return false }
	} else {
		timerDone := make(chan struct{})
		timer := time.AfterFunc(responseTimeout, func() {
			defer close(timerDone)
			stream.cancel()
		})
		stopTimer = sync.OnceValue(func() bool {
			stopped := timer.Stop()
			if !stopped {
				<-timerDone
			}
			return stopped
		})
	}
	if timeoutUntilRequestWritten {
		request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
			WroteHeaders: func() { stopTimer() },
		}))
	}
	go func() {
		defer release()
		defer leave()
		response, err := s.client.boundary.RoundTrip(request, s.clientConn.RoundTrip)
		if !stopTimer() {
			err = os.ErrDeadlineExceeded
		}
		if err == nil && response.StatusCode != http.StatusOK {
			err = E.New("unexpected status: ", response.Status)
		}
		if err != nil {
			if response != nil && response.Body != nil {
				s.client.closeResource(response.Body.Close)
			}
			stream.writer.Close()
			stream.requestBody.Close()
			stream.setup(nil, err)
			return
		}
		stream.setup(response.Body, nil)
	}()
	return stream, nil
}

func joinedAfterFunc(ctx context.Context, callback func()) func() bool {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		callback()
	})
	return sync.OnceValue(func() bool {
		stopped := stop()
		if !stopped {
			<-done
		}
		return stopped
	})
}

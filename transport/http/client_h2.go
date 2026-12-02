package http

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"

	"golang.org/x/net/http2"
)

type http2Session struct {
	clientConn *http2ClientConn
	streams    int
}

func (c *Client) acquireHTTP2(ctx context.Context) (*http2Session, net.Conn, error) {
retry:
	for {
		c.http2Access.Lock()
		for index, session := range c.http2Sessions {
			if session.clientConn.isClosed() {
				if session.streams == 0 {
					c.http2Sessions = slices.Delete(c.http2Sessions, index, index+1)
					c.http2Access.Unlock()
					c.recordCloseError(closeHTTPResource(session.clientConn.Close))
					continue retry
				}
				continue
			}
			if session.clientConn.reserveNewRequest() {
				session.streams++
				c.http2Access.Unlock()
				return session, nil, nil
			}
		}
		offer := c.http2Dial
		if offer == nil {
			offer = &dialOffer{done: make(chan struct{})}
			c.http2Dial = offer
			c.http2Access.Unlock()
			return c.dialHTTP2(ctx, offer)
		}
		c.http2Access.Unlock()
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

func (c *Client) dialHTTP2(ctx context.Context, offer *dialOffer) (*http2Session, net.Conn, error) {
	dialCtx, err := c.ownedDialContext(adapter.ContextForMultiplexSession(ctx))
	if err != nil {
		return nil, nil, c.finishHTTP2Offer(offer, err)
	}
	conn, err := c.tlsDialer.DialTLSContext(dialCtx, c.server)
	if err != nil {
		if tls.IsRuntimeCleanupIncomplete(err) {
			c.recordCloseError(err)
		}
		if ctx.Err() != nil {
			c.finishHTTP2Offer(offer, nil)
			return nil, nil, ctx.Err()
		}
		if adapter.IsOutboundForegroundSlot(err) {
			c.finishHTTP2Offer(offer, nil)
			return nil, nil, err
		}
		return nil, nil, c.finishHTTP2Offer(offer, err)
	}
	if conn.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
		c.http2Access.Lock()
		current := c.http2Dial == offer && !c.isClosed() && ctx.Err() == nil
		if current && !c.disableVersionFallback {
			c.http2Unsupported.Store(true)
		}
		c.http2Access.Unlock()
		c.finishHTTP2Offer(offer, nil)
		if !current {
			c.recordCloseError(closeHTTPResource(conn.Close))
			return nil, nil, errors.Join(net.ErrClosed, ctx.Err())
		}
		return nil, conn, nil
	}
	stop := c.closeOnCancel(ctx, conn)
	clientConn, err := newHTTP2ClientConn(c.http2Transport, conn)
	stopped := stop()
	if err != nil {
		c.recordCloseError(closeHTTPResource(conn.Close))
		return nil, nil, c.finishHTTP2Offer(offer, E.Cause(err, "create HTTP/2 connection"))
	}
	c.http2Access.Lock()
	current := stopped && c.http2Dial == offer && !c.isClosed() && ctx.Err() == nil
	if current {
		clientConn.reserveNewRequest()
		session := &http2Session{clientConn: clientConn, streams: 1}
		c.http2Sessions = append(c.http2Sessions, session)
		c.http2Access.Unlock()
		c.finishHTTP2Offer(offer, nil)
		return session, nil, nil
	}
	c.http2Access.Unlock()
	c.recordCloseError(closeHTTPResource(clientConn.Close))
	c.finishHTTP2Offer(offer, nil)
	return nil, nil, errors.Join(net.ErrClosed, ctx.Err())
}

func (c *Client) finishHTTP2Offer(offer *dialOffer, err error) error {
	c.http2Access.Lock()
	if c.http2Dial == offer {
		c.http2Dial = nil
	}
	offer.err = err
	close(offer.done)
	c.http2Access.Unlock()
	return err
}

func (c *Client) releaseHTTP2(session *http2Session, keepSession bool) {
	c.http2Access.Lock()
	session.streams--
	closeIdle := session.streams == 0 && !keepSession && c.closeIdle.Load()
	if closeIdle {
		index := slices.Index(c.http2Sessions, session)
		closeIdle = index >= 0
		if closeIdle {
			c.http2Sessions = slices.Delete(c.http2Sessions, index, index+1)
		}
	}
	c.http2Access.Unlock()
	if closeIdle {
		c.recordCloseError(closeHTTPResource(session.clientConn.Close))
	}
}

func (c *Client) connectHTTP2(ctx context.Context, session *http2Session, destination M.Socksaddr) (net.Conn, error) {
	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: destination.String()},
		Host:   destination.String(),
		Header: buildRequestHeader(c.headers, c.authorization, false),
	}
	streamConn, err := c.roundTripHTTP2(ctx, session, request, destination)
	if err != nil {
		return nil, err
	}
	return c.ownConnection(ctx, newClientTunnelConn(streamConn))
}

func (c *Client) roundTripHTTP2(ctx context.Context, session *http2Session, request *http.Request, destination M.Socksaddr) (*clientStreamConn, error) {
	keepSession := adapter.KeepSessionFromContext(ctx)
	pipeReader, pipeWriter := pipe.Pipe()
	streamCtx, cancel := context.WithCancel(context.Background())
	request.Body = pipeReader
	request = request.WithContext(streamCtx)
	stop := joinedAfterFunc(ctx, cancel)
	response, err := session.clientConn.roundTrip(request)
	stopped := stop()
	if err == nil && !stopped {
		response.Body.Close()
		err = ctx.Err()
	}
	if err != nil {
		cancel()
		pipeWriter.Close()
		c.releaseHTTP2(session, keepSession)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if isExtendedConnectNotSupported(err) {
			return nil, E.Cause1(errExtendedConnectUnsupported, err)
		}
		return nil, E.Cause(err, "HTTP/2 CONNECT")
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		cancel()
		pipeWriter.Close()
		c.releaseHTTP2(session, keepSession)
		return nil, statusError(response)
	}
	return &clientStreamConn{
		reader:     response.Body,
		writer:     pipeWriter,
		cancel:     cancel,
		onClose:    func() { c.releaseHTTP2(session, keepSession) },
		localAddr:  M.Socksaddr{},
		remoteAddr: destination,
	}, nil
}

// golang.org/x/net/http2 and net/http/internal/http2 have no exported sentinel for a peer
// that lacks SETTINGS_ENABLE_CONNECT_PROTOCOL; RoundTrip returns errExtendedConnectNotSupported
// ("net/http: extended connect not supported by peer").
func isExtendedConnectNotSupported(err error) bool {
	return strings.Contains(err.Error(), "extended connect not supported")
}

func (c *Client) connectAndClose(ctx context.Context, conn net.Conn, destination M.Socksaddr) (net.Conn, error) {
	result, err := c.connect(ctx, conn, destination)
	if err != nil {
		c.recordCloseError(closeHTTPResource(conn.Close))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return c.ownConnection(ctx, result)
}

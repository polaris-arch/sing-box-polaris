package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/tls"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var errFallback = E.New("fallback to HTTP/1.1")

type HTTPSTransportWrapper struct {
	http2Transport *http.Transport
	httpTransport  *http.Transport
	fallback       *atomic.Bool
	boundary       *httpclient.RuntimeTransportBoundary
}

func NewHTTPSTransportWrapper(dialer N.Dialer, serverAddr M.Socksaddr, fallback *atomic.Bool) *HTTPSTransportWrapper {
	wrapper := &HTTPSTransportWrapper{fallback: fallback}
	wrapper.boundary = httpclient.NewRuntimeTransportBoundary(func() error { wrapper.CloseIdleConnections(); return nil })
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, N.NetworkTCP, serverAddr)
	}
	wrapper.httpTransport = &http.Transport{
		DialContext:    dial,
		DialTLSContext: dial,
	}
	wrapper.http2Transport = httpclient.NewHTTP2Transport(nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
		if fallback.Load() {
			return nil, errFallback
		}
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if tlsConn, ok := conn.(tls.Conn); ok && tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
			if closeErr := tlsConn.Close(); closeErr != nil {
				return nil, tls.NewRuntimeCleanupError(closeErr)
			}
			fallback.Store(true)
			return nil, errFallback
		}
		return conn, nil
	})
	wrapper.boundary.BindHTTP1(wrapper.httpTransport)
	wrapper.boundary.BindHTTP1(wrapper.http2Transport)
	return wrapper
}

func (h *HTTPSTransportWrapper) RoundTrip(request *http.Request) (*http.Response, error) {
	return h.boundary.RoundTrip(request, func(request *http.Request) (*http.Response, error) {
		if h.fallback.Load() {
			return h.httpTransport.RoundTrip(request)
		}
		response, err := h.http2Transport.RoundTrip(request)
		if errors.Is(err, errFallback) {
			retry := request.Clone(request.Context())
			if request.GetBody != nil {
				body, getErr := request.GetBody()
				if getErr != nil {
					return nil, getErr
				}
				retry.Body = body
			}
			return h.httpTransport.RoundTrip(retry)
		}
		return response, err
	})
}

// Close retains the historical void signature. Runtime owners use the typed
// terminal method so a failed physical close cannot be mistaken for completion.
func (h *HTTPSTransportWrapper) Close() { _ = h.RuntimeCloseAndWait() }

func (h *HTTPSTransportWrapper) RuntimeCloseAndWait() error { return h.boundary.RuntimeCloseAndWait() }

func (h *HTTPSTransportWrapper) CloseIdleConnections() {
	h.http2Transport.CloseIdleConnections()
	h.httpTransport.CloseIdleConnections()
}

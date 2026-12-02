//go:build go1.27 && !http2legacy && badlinkname

package http

import (
	"errors"
	"net"
	"net/http"
	_ "unsafe"

	"github.com/sagernet/sing-box/common/httpclient"

	"golang.org/x/net/http2"
)

// Same method set as net/http.genericClientConn, the interface returned by
// (*net/http.Transport).http2NewClientConn.
type http2GenericClientConn interface {
	Available() int
	Close() error
	Err() error
	InFlight() int
	Release()
	Reserve() error
	RoundTrip(request *http.Request) (*http.Response, error)
}

type http2ClientConn struct {
	http2GenericClientConn
	boundary *httpclient.RuntimeTransportBoundary
}

func newHTTP2ClientConn(transport *http2.Transport, conn net.Conn) (*http2ClientConn, error) {
	boundary := httpclient.NewRuntimeTransportBoundary(nil)
	guarded, err := boundary.GuardConnection(conn)
	if err != nil {
		return nil, err
	}
	clientConn, err := transportHTTP2NewClientConn(http2TransportInit(transport), guarded, nil)
	if err != nil {
		return nil, errors.Join(err, boundary.Close())
	}
	return &http2ClientConn{http2GenericClientConn: clientConn, boundary: boundary}, nil
}

func (c *http2ClientConn) isClosed() bool {
	return c.Err() != nil
}

func (c *http2ClientConn) reserveNewRequest() bool {
	return c.Reserve() == nil
}

func (c *http2ClientConn) roundTrip(request *http.Request) (*http.Response, error) {
	return c.boundary.RoundTrip(request, c.roundTripInner)
}

func (c *http2ClientConn) roundTripInner(request *http.Request) (*http.Response, error) {
	response, err := c.http2GenericClientConn.RoundTrip(request)
	// net/http/internal/http2 returns errExtendedConnectNotSupported before consuming the reservation.
	if err != nil && isExtendedConnectNotSupported(err) {
		c.Release()
	}
	return response, err
}

//go:linkname http2TransportInit golang.org/x/net/http2.(*Transport).init
func http2TransportInit(transport *http2.Transport) *http.Transport

//go:linkname transportHTTP2NewClientConn net/http.(*Transport).http2NewClientConn
func transportHTTP2NewClientConn(transport *http.Transport, conn net.Conn, internalStateHook func()) (http2GenericClientConn, error)

func (c *http2ClientConn) Close() error {
	return errors.Join(c.http2GenericClientConn.Close(), c.boundary.Close())
}

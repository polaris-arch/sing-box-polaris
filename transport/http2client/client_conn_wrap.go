//go:build go1.27 && !http2legacy && badlinkname

package http2client

import (
	"net"
	"net/http"
	"strings"
	_ "unsafe"
)

// Same method set as net/http.genericClientConn, the interface returned by
// (*net/http.Transport).http2NewClientConn.
type genericClientConn interface {
	clientConn
	Available() int
	Err() error
	InFlight() int
	Release()
}

// http.ClientConn.RoundTrip rejects the :protocol pseudo-header required by extended CONNECT.
type tunnelClientConn struct{ genericClientConn }

func (c tunnelClientConn) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := c.genericClientConn.RoundTrip(request)
	// The internal engine rejects unsupported extended CONNECT before it
	// consumes the reservation.
	if err != nil && strings.Contains(err.Error(), "extended connect not supported") {
		c.Release()
	}
	return response, err
}

func newTunnelTransport(transport *http.Transport) (func(net.Conn) (clientConn, error), error) {
	transportFromH1Transport(transport)
	return func(conn net.Conn) (clientConn, error) {
		clientConn, err := transportHTTP2NewClientConn(transport, conn, nil)
		if err != nil {
			return nil, err
		}
		return tunnelClientConn{clientConn}, nil
	}, nil
}

//go:linkname transportFromH1Transport net/http/internal/http2_test.transportFromH1Transport
func transportFromH1Transport(transport *http.Transport) any

//go:linkname transportHTTP2NewClientConn net/http.(*Transport).http2NewClientConn
func transportHTTP2NewClientConn(transport *http.Transport, conn net.Conn, internalStateHook func()) (genericClientConn, error)

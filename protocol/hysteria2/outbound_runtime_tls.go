//go:build with_quic

package hysteria2

import (
	"context"
	stdTLS "crypto/tls"
	"errors"
	"net"
	"net/http"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/tls"
	qtls "github.com/sagernet/sing-quic"
)

// The native client reaches the exact existing QUIC provider/socket fences.
// STDConfig preserves configured TLS/auth values; unsupported alternate QUIC
// engines are rejected rather than silently replaced by standard TLS.
type outboundRuntimeTLS struct {
	tls.Config
	owner *outboundRuntime
}

var _ qtls.Config = (*outboundRuntimeTLS)(nil)

func newOutboundRuntimeTLS(config tls.Config, owner *outboundRuntime) (tls.Config, error) {
	if _, custom := config.(qtls.Config); custom {
		return nil, errors.New("custom QUIC TLS engine requires its own runtime completion adapter")
	}
	if _, err := config.STDConfig(); err != nil {
		return nil, err
	}
	return &outboundRuntimeTLS{Config: config, owner: owner}, nil
}

func (c *outboundRuntimeTLS) Dial(ctx context.Context, raw net.Conn, config *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	return c.dial(ctx, raw, config, codec, false)
}

func (c *outboundRuntimeTLS) DialEarly(ctx context.Context, raw net.Conn, config *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	return c.dial(ctx, raw, config, codec, true)
}

func (c *outboundRuntimeTLS) dial(ctx context.Context, raw net.Conn, config *quic.Config, codec quic.PacketCodec, early bool) (*quic.Conn, error) {
	standard, err := c.Config.STDConfig()
	if err != nil {
		c.owner.boundary.RecordClose(raw.Close())
		return nil, err
	}
	return c.dialNative(ctx, raw, config, codec, early, standard)
}

func (c *outboundRuntimeTLS) dialNative(ctx context.Context, raw net.Conn, config *quic.Config, codec quic.PacketCodec, early bool, standard *stdTLS.Config) (*quic.Conn, error) {
	ctx, leave, err := c.owner.boundary.BeginDial(ctx)
	if err != nil {
		c.owner.boundary.RecordClose(raw.Close())
		return nil, err
	}
	defer leave()
	session, err := httpclient.DialRuntimeQUIC(ctx, c.owner.nativeCarrier(raw), standard, config, codec, c.owner.boundary.RecordClose)
	if err != nil {
		return nil, err
	}
	if err = c.owner.boundary.RegisterResource(session); err != nil {
		return nil, err
	}
	if !early {
		select {
		case <-session.Conn.HandshakeComplete():
		case <-session.Conn.Context().Done():
			return nil, context.Cause(session.Conn.Context())
		case <-ctx.Done():
			c.owner.boundary.RecordClose(session.RuntimeCloseAndWait())
			return nil, ctx.Err()
		}
	}
	return session.Conn, nil
}

func (c *outboundRuntimeTLS) CreateTransport(raw net.Conn, connection **quic.Conn, config *quic.Config, codec quic.PacketCodec) http.RoundTripper {
	standard, err := c.Config.STDConfig()
	if err != nil {
		return outboundFailedRoundTripper{err}
	}
	transport := &http3.Transport{TLSClientConfig: standard, QUICConfig: config, Dial: func(ctx context.Context, _ string, negotiated *stdTLS.Config, config *quic.Config) (*quic.Conn, error) {
		// Preserve http3.Transport's ALPN/SNI adjustments to its private clone.
		conn, err := c.dialNative(ctx, raw, config, codec, true, negotiated)
		if err == nil {
			*connection = conn
		}
		return conn, err
	}}
	// This transport is private to the authentication offer and remains owned
	// even after auth fails or the foreground request abandons the shared offer.
	if err := c.owner.boundary.RegisterResource(outboundHTTP3Closer{transport}); err != nil {
		return outboundFailedRoundTripper{err}
	}
	return transport
}

func (c *outboundRuntimeTLS) CreatePacketTransport(raw net.PacketConn, remote net.Addr, connection **quic.Conn, config *quic.Config, codec quic.PacketCodec) http.RoundTripper {
	carrier, err := newOutboundRealmPacketCarrier(raw, remote)
	if err != nil {
		return outboundFailedRoundTripper{err}
	}
	// Reuse the native socket/provider callback fences and HTTP3 registration.
	// QUIC applies the codec over the peer-bound carrier, with no raw fd export.
	return c.CreateTransport(carrier, connection, config, codec)
}

type outboundHTTP3Closer struct{ transport *http3.Transport }

func (c outboundHTTP3Closer) RuntimeCloseAndWait() error { return c.transport.Close() }

type outboundFailedRoundTripper struct{ err error }

func (t outboundFailedRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, t.err
}

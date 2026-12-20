package v2rayhttp

import (
	"context"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/badhttp"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/http2client"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type Client struct {
	boundary   *httpclient.RuntimeTransportBoundary
	source     adapter.RuntimeResourceSource
	dialer     N.Dialer
	serverAddr M.Socksaddr
	http2      *http2client.Client
	requestURL url.URL
	host       []string
	method     string
	headers    http.Header
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	var http2Client *http2client.Client
	if tlsConfig != nil {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{"h2"})
		}
		http2Client = http2client.NewClient(tls.NewDialer(dialer, tlsConfig), serverAddr, &http.Transport{
			HTTP2: &http.HTTP2Config{
				SendPingTimeout: time.Duration(options.IdleTimeout),
				PingTimeout:     time.Duration(options.PingTimeout),
			},
		})
	}
	if options.Method == "" {
		options.Method = http.MethodPut
	}
	var requestURL url.URL
	if tlsConfig == nil {
		requestURL.Scheme = "http"
	} else {
		requestURL.Scheme = "https"
	}
	requestURL.Host = serverAddr.String()
	requestURL.Path = options.Path
	err := badhttp.URLSetPath(&requestURL, options.Path)
	if err != nil {
		return nil, E.Cause(err, "parse path")
	}
	if !strings.HasPrefix(requestURL.Path, "/") {
		requestURL.Path = "/" + requestURL.Path
	}
	client := &Client{
		dialer:     dialer,
		serverAddr: serverAddr,
		requestURL: requestURL,
		host:       append([]string(nil), options.Host...),
		method:     options.Method,
		headers:    options.Headers.Build(),
		http2:      http2Client,
	}
	client.source, _ = adapter.RuntimeResourceSourceFromContext(ctx)
	var closePool func() error
	if client.http2 != nil {
		closePool = client.http2.Close
	}
	client.boundary = httpclient.NewRuntimeTransportBoundary(closePool)
	return client, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	ctx, release, err := adapter.AcquireRuntimeOperation(ctx, c.source)
	if err != nil {
		return nil, err
	}
	leave, err := c.boundary.Acquire()
	if err != nil {
		release()
		return nil, err
	}
	defer leave()
	if c.source != nil {
		ctx, err = outbound.ContextForRuntimeOwnedSession(ctx, c.source)
		if err != nil {
			release()
			return nil, err
		}
	}
	conn, err := c.dialContextOwned(ctx)
	if err != nil {
		release()
		return nil, err
	}
	return outbound.WrapRuntimeConn(ctx, release, conn), nil
}

func (c *Client) dialContextOwned(ctx context.Context) (net.Conn, error) {
	if c.http2 == nil {
		return c.dialHTTP(ctx)
	} else {
		return c.dialHTTP2(ctx)
	}
}

func (c *Client) dialHTTP(ctx context.Context) (net.Conn, error) {
	conn, err := c.boundary.Dial(ctx, func(ctx context.Context) (net.Conn, error) {
		return c.dialer.DialContext(ctx, N.NetworkTCP, c.serverAddr)
	})
	if err != nil {
		return nil, err
	}

	request := &http.Request{
		Method: c.method,
		URL:    &c.requestURL,
		Header: c.headers.Clone(),
	}
	switch hostLen := len(c.host); hostLen {
	case 0:
		if c.serverAddr.IsIPv6() {
			request.Host = "[" + c.serverAddr.AddrString() + "]"
		} else {
			request.Host = c.serverAddr.AddrString()
		}
	case 1:
		request.Host = c.host[0]
	default:
		request.Host = c.host[rand.Intn(hostLen)]
	}

	return NewHTTP1Conn(conn, request), nil
}

func (c *Client) dialHTTP2(ctx context.Context) (net.Conn, error) {
	request := &http.Request{
		Method: c.method,
		URL:    &c.requestURL,
		Header: c.headers.Clone(),
	}
	switch hostLen := len(c.host); hostLen {
	case 0:
		// https://github.com/v2fly/v2ray-core/blob/master/transport/internet/http/config.go#L13
		request.Host = "www.example.com"
	case 1:
		request.Host = c.host[0]
	default:
		request.Host = c.host[rand.Intn(hostLen)]
	}
	return c.http2.Open(ctx, request, false)
}

func (c *Client) MultiplexEnabled() bool {
	return c.http2 != nil
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	if c.http2 != nil {
		c.http2.SetKeepIdleConnections(keep)
	}
}

func (c *Client) CloseIdleConnections() {
	if c.http2 != nil {
		c.http2.CloseIdleConnections()
	}
}

func (c *Client) Close() error               { return c.boundary.RuntimeCloseAndWait() }
func (c *Client) RuntimeCloseAndWait() error { return c.Close() }

func (c *Client) StopRuntimeOperations() { c.boundary.StopRuntimeOperations() }

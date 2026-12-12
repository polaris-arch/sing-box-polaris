package httpclient

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestHTTP2FallbackAuthorityIsolation(t *testing.T) {
	transport := &http2Transport{fallbackAuthority: make(map[string]struct{})}

	transport.markH2Fallback("a.example:443")
	if !transport.isH2Fallback("a.example:443") {
		t.Fatal("a.example:443 should be marked")
	}
	if transport.isH2Fallback("b.example:443") {
		t.Fatal("b.example:443 must remain unmarked after marking a.example")
	}

	transport.markH2Fallback("b.example:443")
	if !transport.isH2Fallback("b.example:443") {
		t.Fatal("b.example:443 should be marked after explicit mark")
	}
	if !transport.isH2Fallback("a.example:443") {
		t.Fatal("a.example:443 mark must survive marking another authority")
	}
}

func TestHTTP2FallbackEmptyAuthorityNoOp(t *testing.T) {
	transport := &http2Transport{fallbackAuthority: make(map[string]struct{})}

	transport.markH2Fallback("")
	if len(transport.fallbackAuthority) != 0 {
		t.Fatalf("empty authority must not be stored, got %d entries", len(transport.fallbackAuthority))
	}
	if transport.isH2Fallback("") {
		t.Fatal("isH2Fallback must be false for empty authority")
	}
}

func TestHTTP2FallbackPreservesRequestBody(t *testing.T) {
	for _, test := range []struct {
		name      string
		enableH2  bool
		wantProto int
	}{
		{"h2", true, 2},
		{"fallback", false, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(w, r.Body)
			}))
			server.EnableHTTP2 = test.enableH2
			server.StartTLS()
			t.Cleanup(server.Close)

			certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			tlsConfig, err := tls.NewSTDClient(t.Context(), log.NewNOPFactory().Logger(), M.SocksaddrFromNet(server.Listener.Addr()).AddrString(), option.OutboundTLSOptions{
				Certificate: []string{string(certificate)},
			})
			if err != nil {
				t.Fatal(err)
			}
			transport := newHTTP2Transport(N.SystemDialer, tlsConfig, option.HTTP2Options{}, true)
			t.Cleanup(func() {
				if err := transport.Close(); err != nil {
					t.Error(err)
				}
			})
			const payload = "non-replayable body"
			body := &fallbackTestBody{Reader: strings.NewReader(payload)}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, body)
			if err != nil {
				t.Fatal(err)
			}
			response, err := transport.RoundTrip(request)
			if err != nil {
				t.Fatal(err)
			}
			echo, err := io.ReadAll(response.Body)
			closeErr := response.Body.Close()
			if err != nil || closeErr != nil || response.ProtoMajor != test.wantProto || string(echo) != payload {
				t.Fatalf("HTTP/%d body %q, read error %v, close error %v", response.ProtoMajor, echo, err, closeErr)
			}
			if count := body.closes.Load(); count != 1 {
				t.Fatalf("request body closed %d times, want 1", count)
			}
		})
	}
}

type fallbackTestBody struct {
	*strings.Reader
	closes atomic.Int32
}

func (b *fallbackTestBody) Read(buffer []byte) (int, error) {
	if b.closes.Load() != 0 {
		return 0, net.ErrClosed
	}
	return b.Reader.Read(buffer)
}

func (b *fallbackTestBody) Close() error {
	b.closes.Add(1)
	return nil
}

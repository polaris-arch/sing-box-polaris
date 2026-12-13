package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
)

func requireNotAccepting(t *testing.T, address string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatal("API listener still accepts after close")
	}
}

type failingHTTPListener struct {
	net.Listener
	failure error
}

func (l *failingHTTPListener) Close() error {
	if err := l.Listener.Close(); err != nil {
		return err
	}
	return l.failure
}

func TestScopeCloseReleasesAPIEndpoint(t *testing.T) {
	failure := errors.New("API listener close failed")
	for _, tt := range []struct {
		name  string
		serve bool
		want  error
	}{
		{name: "before Serve"},
		{name: "after Serve", serve: true},
		{name: "listener failure before Serve", want: failure},
		{name: "listener failure after Serve", serve: true, want: failure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := listener.Addr().String()
			if tt.want != nil {
				listener = &failingHTTPListener{Listener: listener, failure: tt.want}
			}
			endpoint := &apiEndpoint{listener: listener, conns: make(map[*apiOwnedConn]struct{}), serveDone: make(chan struct{})}
			scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
			scope.Add(endpoint.close)
			t.Cleanup(func() { _ = scope.Close() })
			if tt.serve {
				endpoint.startHandler(scope.Context(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}))
				client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: time.Second}
				response, err := client.Get("http://" + address)
				if err != nil {
					t.Fatal(err)
				}
				response.Body.Close()
				if response.StatusCode != http.StatusNoContent {
					t.Fatalf("HTTP status = %d; want %d", response.StatusCode, http.StatusNoContent)
				}
			}
			if err := scope.Close(); !errors.Is(err, tt.want) {
				t.Fatalf("scope.Close() = %v; want %v", err, tt.want)
			}
			requireNotAccepting(t, address)
		})
	}
}

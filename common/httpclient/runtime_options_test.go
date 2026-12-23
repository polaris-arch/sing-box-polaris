package httpclient

import (
	"context"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

func TestRuntimeHTTPVariantEligibilityMatchesBuild(t *testing.T) {
	for _, test := range []struct {
		options   option.HTTPClientOptions
		supported bool
	}{
		{option.HTTPClientOptions{Version: 1}, true},
		{option.HTTPClientOptions{Version: 2}, true},
		{option.HTTPClientOptions{Version: 3}, C.WithQUIC},
		{option.HTTPClientOptions{Version: 4}, false},
		{option.HTTPClientOptions{Engine: "future"}, false},
		{option.HTTPClientOptions{Engine: "apple"}, runtime.GOOS == "darwin" && C.CGO_ENABLED},
		{option.HTTPClientOptions{Engine: "apple", Version: 1}, false},
		{option.HTTPClientOptions{Engine: "apple", Version: 3}, false},
		{option.HTTPClientOptions{Engine: "apple", DisableVersionFallback: true}, false},
	} {
		if (ValidateRuntimeOptions(test.options) == nil) != test.supported {
			t.Fatalf("build/variant mismatch: %+v", test)
		}
	}
}

func TestRuntimeHTTPDuplicateAndEmptyDefinitionsFailBeforeTransportConstruction(t *testing.T) {
	for _, clients := range [][]option.HTTPClient{
		{{Tag: "same"}, {Tag: "same"}}, {{Tag: ""}},
	} {
		manager := NewManager(context.Background(), log.NewNOPFactory().Logger(), clients, "")
		defer manager.RuntimeCloseAndWait()
		called := false
		err := manager.PrepareRuntime(func() (*ManagedTransport, error) { called = true; return nil, nil })
		if err == nil || called || len(manager.managedTransports) != 0 {
			t.Fatal("invalid definitions constructed a transport", err)
		}
	}
}

type runtimeHTTPDetourRegistry struct {
	adapter.OutboundManager
	target adapter.Outbound
}

func (r *runtimeHTTPDetourRegistry) Outbound(tag string) (adapter.Outbound, bool) {
	return r.target, tag == "direct" && r.target != nil
}

type runtimeHTTPDetourDirect struct {
	adapter.Outbound
	empty bool
}

func (o *runtimeHTTPDetourDirect) IsEmpty() bool { return o.empty }

func TestRuntimeHTTPFreezeChecksExplicitEmptyDirectDetours(t *testing.T) {
	for _, test := range []struct {
		name       string
		detour     string
		target     adapter.Outbound
		lateTarget bool
		skipCheck  bool
		reject     bool
	}{
		{name: "empty direct", detour: "direct", target: &runtimeHTTPDetourDirect{empty: true}, reject: true},
		{name: "declared later", detour: "direct", target: &runtimeHTTPDetourDirect{empty: true}, lateTarget: true, reject: true},
		{name: "configured direct", detour: "direct", target: &runtimeHTTPDetourDirect{}},
		{name: "legacy exemption", detour: "direct", target: &runtimeHTTPDetourDirect{empty: true}, skipCheck: true},
		{name: "implicit default", target: &runtimeHTTPDetourDirect{empty: true}},
		{name: "unresolved detour", detour: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			registry := &runtimeHTTPDetourRegistry{}
			if !test.lateTarget {
				registry.target = test.target
			}
			ctx := service.ContextWith[adapter.OutboundManager](t.Context(), registry)
			logger := log.NewNOPFactory().Logger()
			manager := NewManager(ctx, logger, nil, "")
			t.Cleanup(func() {
				if err := manager.RuntimeCloseAndWait(); err != nil {
					t.Error(err)
				}
			})
			options := option.HTTPClientOptions{
				DialerOptions:           option.DialerOptions{Detour: test.detour},
				DefaultOutbound:         test.detour == "",
				DisableEmptyDirectCheck: test.skipCheck,
			}
			if err := manager.PrepareRuntime(func() (*ManagedTransport, error) {
				return NewTransport(ctx, logger, "", options)
			}); err != nil {
				t.Fatal(err)
			}
			registry.target = test.target
			err := manager.FreezeRuntime()
			if test.reject {
				if err == nil || !strings.Contains(err.Error(), "detour to an empty direct outbound makes no sense") || manager.frozen {
					t.Fatalf("empty direct detour was not rejected before freeze: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

type runtimeRecursiveHTTP struct {
	target *ManagedTransport
	calls  int
}

func (r *runtimeRecursiveHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	r.calls++
	return r.target.RoundTrip(request)
}
func (*runtimeRecursiveHTTP) Close() error          { return nil }
func (*runtimeRecursiveHTTP) CloseIdleConnections() {}

func TestRuntimeHTTPNamedManagerSelfReferenceIsRejectedWithinOriginalEpoch(t *testing.T) {
	inner := &runtimeRecursiveHTTP{}
	managed := &ManagedTransport{tag: "same-tag", factory: func() (innerTransport, error) { return inner, nil }}
	inner.target = managed
	managed.epoch.Store(&transportEpoch{transport: inner})
	if err := managed.initializeRuntime(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer managed.RuntimeCloseAndWait()
	request, _ := http.NewRequest(http.MethodGet, "https://fixture.invalid", nil)
	if _, err := managed.RoundTrip(request); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatal("manager self-reference escaped request loop protection", err)
	}
	if inner.calls != 1 {
		t.Fatal("recursive transport was entered twice")
	}
}

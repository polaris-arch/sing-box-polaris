package tun

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	nativeTun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
)

type resolvedTestNetworkManager struct {
	adapter.NetworkManager
}

func (*resolvedTestNetworkManager) InterfaceMonitor() nativeTun.DefaultInterfaceMonitor {
	return nil
}

func TestJSONResolvedOwnershipReachesInboundNativeOptions(t *testing.T) {
	for _, external := range []bool{false, true} {
		options := option.TunInboundOptions{}
		encoded, err := json.Marshal(map[string]any{
			"auto_route": true, "dns_mode": "hijack", "linux_resolved_external": external,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(encoded, &options); err != nil {
			t.Fatal(err)
		}
		ctx := service.ContextWith[adapter.NetworkManager](context.Background(), &resolvedTestNetworkManager{})
		value, err := NewInbound(ctx, nil, log.NewNOPFactory().Logger(), "test", options)
		if err != nil {
			t.Fatal(err)
		}
		inbound := value.(*Inbound)
		if inbound.tunOptions.LinuxResolvedExternal != external || inbound.tunOptions.DNSModeOrDefault() != nativeTun.DNSModeHijack || !inbound.tunOptions.AutoRoute {
			t.Fatalf("native options lost resolver ownership or DNS interception: %+v", inbound.tunOptions)
		}
	}
}

type scopedStartTestTun struct {
	nativeTun.Tun
	cancel context.CancelFunc
}

func (t *scopedStartTestTun) Start() error { return errors.New("unscoped TUN startup") }

func (t *scopedStartTestTun) StartContext(ctx context.Context) error {
	t.cancel()
	return ctx.Err()
}

type scopedStartTestStack struct{ nativeTun.Stack }

func (*scopedStartTestStack) Start() error { return nil }

func TestLegacyTunStartUsesLifecycleScope(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	inbound := &Inbound{
		logger:   logger,
		tunIf:    &scopedStartTestTun{cancel: cancel},
		tunStack: &scopedStartTestStack{},
	}
	if err := scope.Start("tun", inbound, adapter.StartStatePostStart); !errors.Is(err, context.Canceled) {
		t.Fatalf("TUN startup did not observe owner cancellation: %v", err)
	}
}

func (*resolvedTestNetworkManager) RegisterAutoRedirectOutputMark(uint32) error { return nil }

type resolvedTestRouter struct{ adapter.Router }

func (*resolvedTestRouter) RuleSet(string) (adapter.RuleSet, bool) { return nil, true }

// Forwarded flows stay tracked only where a route-only change can reset them:
// on a device that changes keep, routing without auto-redirect.
func TestTracksForwardedFlowsOnlyWhereRoutesHandOver(t *testing.T) {
	if !C.IsLinux || C.IsAndroid {
		t.Skip("route-only TUN handover is Linux only")
	}
	for _, test := range []struct {
		name   string
		change func(*option.TunInboundOptions)
		tracks bool
	}{
		{"handover", func(*option.TunInboundOptions) {}, true},
		{"without linux_resolved_external", func(options *option.TunInboundOptions) { options.LinuxResolvedExternal = false }, false},
		{"route_address_set", func(options *option.TunInboundOptions) { options.RouteAddressSet = []string{"set"} }, false},
		{"route_exclude_address_set", func(options *option.TunInboundOptions) { options.RouteExcludeAddressSet = []string{"set"} }, false},
		{"auto_redirect", func(options *option.TunInboundOptions) { options.AutoRedirect = true }, false},
		{"without auto_route", func(options *option.TunInboundOptions) { options.AutoRoute = false }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := option.TunInboundOptions{AutoRoute: true, LinuxResolvedExternal: true}
			test.change(&options)
			ctx := service.ContextWith[adapter.NetworkManager](context.Background(), &resolvedTestNetworkManager{})
			value, err := NewInbound(ctx, &resolvedTestRouter{}, log.NewNOPFactory().Logger(), "test", options)
			if err != nil {
				t.Fatal(err)
			}
			if tracks := value.(*Inbound).tracksForwardedFlows(); tracks != test.tracks {
				t.Fatalf("tracks forwarded flows %v", tracks)
			}
		})
	}
}

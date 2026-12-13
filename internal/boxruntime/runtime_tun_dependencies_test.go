package boxruntime

import (
	"context"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
)

func tunDependencyFixtureNode(t *testing.T, ctx context.Context, options option.Options) runtimegraph.DependencyNode {
	t.Helper()
	_, configs, err := runtimeConfigNodes(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	return configs["inbound:tun"].node
}

func TestRuntimeTunRollbackReportsLateReset(t *testing.T) {
	var reset bool
	operation := RuntimeConfigOperation{
		Errors:          []RuntimePlanError{{Code: "TUN_RESTORATION_INCOMPLETE"}},
		tunSessionReset: func() bool { return reset },
	}
	first := cloneRuntimeOperation(operation)
	reset = true
	last := cloneRuntimeOperation(operation)
	if len(first.Errors) != 1 || len(last.Errors) != 2 || last.Errors[0].Code != "TUN_RESTORATION_INCOMPLETE" ||
		last.Errors[1].Code != "TUN_SESSIONS_RESET" || len(cloneRuntimeOperation(last).Errors) != 2 {
		t.Fatal("rollback receipt lost or duplicated a reset", first.Errors, last.Errors)
	}
}

func TestRuntimeTunDoesNotCaptureDefaultResolverOrProxyConfiguration(t *testing.T) {
	options := option.Options{Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun", Options: &option.TunInboundOptions{}}}, Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}}}}
	before := tunDependencyFixtureNode(t, context.Background(), options)
	options.Route = &option.RouteOptions{DefaultDomainResolver: &option.DomainResolveOptions{Server: "resolver"}}
	options.DNS = &option.DNSOptions{Servers: []option.DNSServerOptions{{Type: C.DNSTypeUDP, Tag: "resolver", Options: &option.RemoteDNSServerOptions{}}}}
	after := tunDependencyFixtureNode(t, context.Background(), options)
	if before.Fingerprint != after.Fingerprint {
		t.Fatal("default DNS policy recreated unchanged TUN")
	}
	options.Outbounds = append(options.Outbounds, option.Outbound{Type: C.TypeVLESS, Tag: "new-proxy", Options: map[string]any{"server": "example.invalid"}})
	more := tunDependencyFixtureNode(t, context.Background(), options)
	if after.Fingerprint != more.Fingerprint {
		t.Fatal("ordinary proxy addition recreated unchanged TUN")
	}
}

func TestRuntimeTunKeepsExplicitRouteSetDependencies(t *testing.T) {
	options := option.Options{Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun", Options: &option.TunInboundOptions{RouteAddressSet: []string{"include"}, RouteExcludeAddressSet: []string{"exclude"}}}}}
	node := tunDependencyFixtureNode(t, context.Background(), options)
	joined := strings.Join(node.Dependencies, ",")
	if !strings.Contains(joined, "rule-set:include") || !strings.Contains(joined, "rule-set:exclude") {
		t.Fatal("physical route set dependency omitted", node.Dependencies)
	}
}

func TestRuntimeTunTCPFlowCapabilityIsNotProxyMembership(t *testing.T) {
	base := option.Options{Outbounds: []option.Outbound{{Type: C.TypeDirect}, {Type: C.TypeVLESS}, {Type: C.TypeSelector}}}
	flow, err := runtimeTunTCPFlowCapability(base)
	if err != nil || flow {
		t.Fatal("ordinary proxies incorrectly require TCP Flow", flow, err)
	}
	base.Endpoints = []option.Endpoint{{Type: C.TypeWireGuard}}
	flow, err = runtimeTunTCPFlowCapability(base)
	if err != nil || !flow {
		t.Fatal("WireGuard capability omitted", flow, err)
	}
	base.Endpoints = []option.Endpoint{{Type: "custom-unknown"}}
	if _, err = runtimeTunTCPFlowCapability(base); err == nil {
		t.Fatal("unknown endpoint capability guessed")
	}
}

func TestRuntimeTunLinuxGSOFingerprintCapturesFirstFlowEndpoint(t *testing.T) {
	if !C.IsLinux || C.IsAndroid {
		t.Skip("native Linux TUN capability")
	}
	options := option.Options{}
	before, err := runtimeTunPhysicalInputs(context.Background(), options, "tun", &option.TunInboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	options.Endpoints = []option.Endpoint{{Type: C.TypeWireGuard}}
	after, err := runtimeTunPhysicalInputs(context.Background(), options, "tun", &option.TunInboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if before.LinuxGSO || !after.LinuxGSO {
		t.Fatal("startup capability transition not captured")
	}
	already, err := runtimeTunPhysicalInputs(context.Background(), option.Options{}, "tun", &option.TunInboundOptions{MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	if !already.LinuxGSO {
		t.Fatal("constructor-derived GSO omitted")
	}

	options = option.Options{Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: &option.TunInboundOptions{InterfaceName: "polaris-tun0"}}}}
	captured, err := runtimeTunDependencySignatures(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	options.Endpoints = []option.Endpoint{{Type: C.TypeTailscale, Tag: "ts", Options: &option.TailscaleEndpointOptions{}}}
	candidate, err := runtimeTunDependencySignatures(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if runtimeTunDependencyChanges(captured, candidate) {
		t.Fatal("a managed default-MTU TUN must retain its forwarding capability when the first Tailscale endpoint comes or goes")
	}
}

type tunDependencyHostFixture struct {
	adapter.NetworkManager
	bridges []string
}

func (*tunDependencyHostFixture) NetworkMonitor() tun.NetworkUpdateMonitor      { return nil }
func (*tunDependencyHostFixture) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (h *tunDependencyHostFixture) BridgeInterfaces() []string                  { return h.bridges }
func TestRuntimeTunStableBridgeFingerprintAndUnknownTopologyGap(t *testing.T) {
	host := &tunDependencyHostFixture{bridges: []string{"br-b", "br-a"}}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.NetworkManager](ctx, host)
	before, err := runtimeTunPhysicalInputs(ctx, option.Options{}, "tun", &option.TunInboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if before.BridgeInterfaces[0] != "br-a" || host.bridges[0] != "br-b" {
		t.Fatal("bridge fingerprint aliased live inventory")
	}
	host.bridges = []string{"br-c"}
	after, err := runtimeTunPhysicalInputs(ctx, option.Options{}, "tun", &option.TunInboundOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if before.BridgeInterfaces[0] == after.BridgeInterfaces[0] {
		t.Fatal("actual stable host bridge change omitted")
	}
	_, err = runtimeTunPhysicalInputs(ctx, option.Options{Outbounds: []option.Outbound{{Type: C.TypeBridge}}}, "tun", &option.TunInboundOptions{})
	if err == nil || !strings.Contains(err.Error(), "bridge topology") {
		t.Fatal("generated bridge topology was guessed", err)
	}
}

func TestRuntimeClientTunMTUReplacementRechecksCapturedPhysicalFacts(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("desktop-local physical-owner variant")
	}
	host := &tunDependencyHostFixture{bridges: []string{"bridge-old"}}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.NetworkManager](ctx, host)
	v4 := "172.19.0.1/16"
	if runtime.GOOS == "darwin" {
		v4 = "172.19.0.1/30"
	}
	base := &option.TunInboundOptions{Address: []netip.Prefix{netip.MustParsePrefix(v4)}, MTU: 1500}
	before := option.Options{Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: base}}}
	captured, err := runtimeTunDependencySignatures(ctx, before)
	if err != nil {
		t.Fatal(err)
	}
	next := *base
	next.MTU = 1600
	after := option.Options{Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: &next}}}
	if problems := runtimeClientTunDependencyProblems(ctx, before, after, captured, 1); len(problems) != 0 {
		t.Fatal("finite MTU replacement not admitted", problems)
	}
	if problems := runtimeClientTunDependencyProblems(ctx, before, after, captured, 0); len(problems) == 0 {
		t.Fatal("old consumer acquired physical replacement")
	}
	host.bridges = []string{"bridge-new"}
	if problems := runtimeClientTunDependencyProblems(ctx, before, after, captured, 1); len(problems) == 0 {
		t.Fatal("both sides recaptured today's host, concealing drift")
	}
	host.bridges = []string{"bridge-old"}
	next.InterfaceName = "foreign-device"
	problems := runtimeClientTunDependencyProblems(ctx, before, after, captured, 1)
	if runtime.GOOS == "windows" {
		// A valid Windows name is a classified edit: the old adapter is
		// suspended before the new one is staged under the new name.
		if len(problems) != 0 {
			t.Fatal("classified Windows adapter rename not admitted", problems)
		}
	} else if len(problems) == 0 {
		t.Fatal("unrecognized device identity edit admitted")
	}
	// No platform classifies this name, so it stays an unrecognized identity.
	next.InterfaceName = "foreign.device"
	if problems := runtimeClientTunDependencyProblems(ctx, before, after, captured, 1); len(problems) == 0 {
		t.Fatal("unrecognized device identity edit admitted")
	}
}

func TestRuntimeTunPublicationRejectsHostDriftAfterPhysicalStage(t *testing.T) {
	host := &tunDependencyHostFixture{bridges: []string{"bridge-at-prepare"}}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.NetworkManager](ctx, host)
	options := option.Options{Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "tun-in", Options: &option.TunInboundOptions{MTU: 1500}}}}
	captured, err := runtimeTunDependencySignatures(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	instance := &Box{runtime: &runtimeCoordinator{ctx: ctx}}
	prepared := &preparedRuntimeGraph{options: options, tunDependencies: captured}
	if err := instance.validateRuntimeTunPublication(context.Background(), prepared); err != nil {
		t.Fatal(err)
	}
	host.bridges = []string{"bridge-after-stage"}
	if err := instance.validateRuntimeTunPublication(context.Background(), prepared); err == nil {
		t.Fatal("publication trusted pre-stage physical inputs")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := instance.validateRuntimeTunPublication(canceled, prepared); err != context.Canceled {
		t.Fatal("observer cancellation lost", err)
	}
}

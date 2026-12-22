package boxruntime

import (
	"bytes"
	"context"
	"encoding/binary"
	stdjson "encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"github.com/sagernet/sing/service"

	mdns "github.com/miekg/dns"
)

type runtimeInboundFixture struct {
	tag    string
	stages atomic.Int32
	closed atomic.Int32
}

func (i *runtimeInboundFixture) Type() string { return C.TypeSOCKS }
func (i *runtimeInboundFixture) Tag() string  { return i.tag }
func (i *runtimeInboundFixture) Start(adapter.StartStage, *adapter.Scope) error {
	panic("legacy inbound Start invoked")
}
func (i *runtimeInboundFixture) RuntimeValidate() error { return nil }
func (i *runtimeInboundFixture) PrepareRuntime(adapter.StartStage, *adapter.Scope) error {
	i.stages.Add(1)
	return nil
}
func (i *runtimeInboundFixture) RuntimeListeners() []*listener.Listener { return nil }

func TestRuntimeInboundInventoryPreservesUnchangedReceiver(t *testing.T) {
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.test"), nil)
	registry := service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry)
	var objects []*runtimeInboundFixture
	inbound.Register[option.SocksInboundOptions](registry, C.TypeSOCKS, func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.SocksInboundOptions) (adapter.Inbound, error) {
		instance := &runtimeInboundFixture{tag: tag}
		objects = append(objects, instance)
		if err := adapter.DeferConstructionCleanup(ctx, func() error { instance.closed.Add(1); return nil }); err != nil {
			return nil, err
		}
		return instance, nil
	})
	options.Inbounds = []option.Inbound{{Type: C.TypeSOCKS, Tag: "ingress", Options: &option.SocksInboundOptions{}}}
	instance, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	f.box = instance
	t.Cleanup(func() {
		if err := instance.closeRuntimeResourcesContext(runtimeTestContext(t)); err != nil {
			t.Error(err)
		}
		if err := instance.CloseWithResult(); err != nil {
			t.Error(err)
		}
	})
	f.start(t)
	oldLease, oldView := f.acquire(t)
	member, ok := oldView.inbounds.Get("ingress")
	if !ok || member != objects[0] {
		t.Fatal("initial graph lacks exact inbound")
	}
	if objects[0].stages.Load() != int32(len(adapter.ListStartStages)) {
		t.Fatal("initial inbound stages not run")
	}
	routeCopy := *options.Route
	options.Route = &routeCopy
	options.Route.Final = "a"
	encoded, err := json.MarshalContext(f.ctx, options.Options)
	if err != nil {
		t.Fatal(err)
	}
	_, request := f.plan(t, encoded)
	result, err := instance.applyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Active.Revision != request.Expected.Revision+1 {
		t.Fatalf("not committed: %+v", result)
	}
	newLease, newView := f.acquire(t)
	defer newLease.Release()
	current, ok := newView.inbounds.Get("ingress")
	if !ok || current != member || len(objects) != 1 {
		t.Fatal("route edit restarted unaffected inbound")
	}
	if objects[0].stages.Load() != int32(len(adapter.ListStartStages)) {
		t.Fatal("borrowed inbound restarted")
	}
	oldLease.Release()
}

func TestRuntimeClientIngressShapePolicyAndNegativeControls(t *testing.T) {
	old := `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":1080}]`
	for _, test := range []struct {
		name, next string
		allowed    bool
	}{
		{"port", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}]`, true},
		{"allowLAN", `[{"type":"mixed","tag":"mixed-in","listen":"0.0.0.0","listen_port":1080}]`, true},
		{"App allowLAN", `[{"type":"mixed","tag":"mixed-in","listen":"::","listen_port":1080}]`, true},
		{"first canary", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":1080},{"type":"direct","tag":"np-probe-in","listen":"127.0.0.1","listen_port":2080,"network":"udp"}]`, true},
		{"canary wildcard", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":1080},{"type":"direct","tag":"np-probe-in","listen":"0.0.0.0","listen_port":2080,"network":"udp"}]`, false},
		{"canary TCP", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":1080},{"type":"direct","tag":"np-probe-in","listen":"127.0.0.1","listen_port":2080,"network":"tcp"}]`, false},
		{"zero", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}]`, false},
		{"protocol", `[{"type":"http","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}]`, false},
		{"new auth", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080,"users":[{"username":"x","password":"private"}]}]`, false},
		{"new carrier", `[]`, false},
		{"duplicate", `[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":1080},{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":2080}]`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := runtimeClientInboundChanges([]byte(old), []byte(test.next), 1); got != test.allowed {
				t.Fatalf("shape=%v, want %v", got, test.allowed)
			}
			for _, policy := range []uint32{0, 2, ^uint32(0)} {
				if runtimeClientInboundChanges([]byte(old), []byte(test.next), policy) {
					t.Fatal("unknown/old consumer admitted a new shape", policy)
				}
			}
		})
	}
}

func TestRuntimeClientTunExclusionsDoNotAdmitOtherChanges(t *testing.T) {
	old := []byte(`[{"type":"tun","tag":"tun-in","auto_route":true,"address":"172.19.0.1/16"},{"type":"mixed","tag":"mixed-in","listen_port":7890}]`)
	next := bytes.Replace(old, []byte(`"auto_route":true`), []byte(`"auto_route":true,"route_exclude_address":["100.64.0.0/10","fc00::/7"]`), 1)
	if !runtimeOnlyChangesTunExclusions(old, next) || !runtimeOnlyChangesTunExclusions(next, old) {
		t.Fatal("adding or removing exclusions should keep Wintun")
	}
	if C.IsWindows {
		config := func(inbounds []byte) []byte { return fmt.Appendf(nil, `{"inbounds":%s}`, inbounds) }
		impacts, problems := runtimeConfigCompatibilityWithClientImpactPolicy(context.Background(), config(old), config(next), option.Options{}, RuntimeClientImpactPolicyExplicit, nil)
		if len(problems) != 0 || len(impacts) != 1 || impacts[0].ReconnectRequired || runtimeAcceptedListenerReconnect(impacts) {
			t.Fatalf("unexpected Wintun exclusion plan: %+v, %+v", impacts, problems)
		}
	}
	for _, other := range [][]byte{
		old, bytes.Replace(next, []byte("7890"), []byte("7891"), 1),
		bytes.Replace(next, []byte("true"), []byte("false"), 1),
		bytes.Replace(next, []byte(`"address"`), []byte(`"strict_route":true,"address"`), 1),
	} {
		if runtimeOnlyChangesTunExclusions(old, other) {
			t.Fatal(string(other))
		}
	}
}

func TestRuntimeClientTunShapesPreservePlatformBoundaries(t *testing.T) {
	for _, platform := range []string{"linux", "windows", "darwin", "android", "ios"} {
		t.Run(platform, func(t *testing.T) {
			v4 := "172.19.0.1/16"
			if platform == "darwin" {
				v4 = "172.19.0.1/30"
			}
			content := fmt.Sprintf(`{"type":"tun","tag":"tun-in","address":%q,"mtu":1500,"auto_route":true}`, v4)
			var fields map[string]stdjson.RawMessage
			if err := stdjson.Unmarshal([]byte(content), &fields); err != nil {
				t.Fatal(err)
			}
			want := true // geometry only; registered-owner authority is tested through public Plan
			if runtimeClientTunShape(fields, platform) != want {
				t.Fatal("wrong platform boundary")
			}
			fields["address"] = stdjson.RawMessage(`["10.0.0.1/24"]`)
			if runtimeClientTunShape(fields, platform) {
				t.Fatal("arbitrary address editor admitted")
			}
			fields["address"] = stdjson.RawMessage(fmt.Sprintf("%q", v4))
			fields["include_mac_address"] = stdjson.RawMessage(`["02:00:00:00:00:01"]`)
			fields["auto_redirect"] = stdjson.RawMessage(`true`)
			if runtimeClientTunShape(fields, platform) != (platform == "linux") {
				t.Fatal("MAC filtering crossed platform")
			}
		})
	}
}

// Only Wintun replacement covers a rename; Linux keeps its fixed name and
// macOS forbids the field, so a rename there is still a restart decision.
func TestRuntimeClientTunRenameIsWindowsOnly(t *testing.T) {
	tun := func(name, address string) []byte {
		return []byte(fmt.Sprintf(`[{"type":"tun","tag":"tun-in","interface_name":%q,"address":%q,"mtu":1500,"auto_route":true}]`, name, address))
	}
	for _, test := range []struct {
		platform, address, before, after string
		want                             bool
	}{
		{"windows", "172.19.0.1/16", "Polaris", "Polaris_2", true},
		{"linux", "172.19.0.1/16", "polaris-tun0", "polaris-tun1", false},
		{"darwin", "172.19.0.1/30", "utun9", "utun10", false},
	} {
		before, after := tun(test.before, test.address), tun(test.after, test.address)
		if got := runtimeClientInboundChangesFor(test.platform, before, after, 1); got != test.want {
			t.Fatalf("%s rename classified %v, want %v", test.platform, got, test.want)
		}
		if runtimeClientInboundChangesFor(test.platform, before, after, 0) {
			t.Fatal("rename admitted without client impact policy", test.platform)
		}
	}
	if runtimeClientInboundChangesFor("windows", tun("Polaris", "172.19.0.1/16"), tun("bad name", "172.19.0.1/16"), 1) {
		t.Fatal("invalid Windows interface name admitted")
	}
}

// The Linux client runs a saved MAC filter as local-only capture while host
// forwarding is off, and swaps back in place when forwarding returns.
func TestRuntimeClientTunIncludeInterfaceIsLinuxOnly(t *testing.T) {
	const degraded = `[{"type":"tun","tag":"tun-in","interface_name":"polaris-tun0","address":["172.19.0.1/16","fdfe:dcba:9876::1/126"],"mtu":9000,"auto_route":true,"strict_route":true,"include_interface":["lo"]}]`
	for _, full := range []string{
		`[{"type":"tun","tag":"tun-in","interface_name":"polaris-tun0","address":["172.19.0.1/16","fdfe:dcba:9876::1/126"],"mtu":9000,"auto_route":true,"strict_route":true,"auto_redirect":true,"include_mac_address":["02:00:00:00:00:0a"]}]`,
		`[{"type":"tun","tag":"tun-in","interface_name":"polaris-tun0","address":["172.19.0.1/16","fdfe:dcba:9876::1/126"],"mtu":9000,"auto_route":true,"strict_route":true,"auto_redirect":true,"exclude_mac_address":["02:00:00:00:00:0a"]}]`,
	} {
		if !runtimeClientInboundChangesFor("linux", []byte(degraded), []byte(full), 1) || !runtimeClientInboundChangesFor("linux", []byte(full), []byte(degraded), 1) {
			t.Fatal("Linux forwarding fallback requires restart", full)
		}
	}
	if runtimeClientInboundChangesFor("linux", []byte(degraded), []byte(strings.Replace(degraded, `"lo"`, `"eth0"`, 1)), 1) {
		t.Fatal("arbitrary include_interface admitted")
	}
	for _, platform := range []string{"linux", "windows", "darwin", "android", "ios"} {
		v4 := "172.19.0.1/16"
		if platform == "darwin" {
			v4 = "172.19.0.1/30"
		}
		before := fmt.Sprintf(`[{"type":"tun","tag":"tun-in","address":%q,"mtu":1500,"auto_route":true}]`, v4)
		after := strings.Replace(before, `}]`, `,"include_interface":["lo"]}]`, 1)
		if got := runtimeClientInboundChangesFor(platform, []byte(before), []byte(after), 1); got != (platform == "linux") {
			t.Fatalf("%s include_interface classified %v", platform, got)
		}
	}
}

// The Linux client's root helper owns resolved DNS on polaris-tun0, so only
// routing may change in place; anything that recreates the device restarts.
func TestRuntimeClientTunResolvedExternalAdmitsOnlyRouting(t *testing.T) {
	const degraded = `[{"type":"tun","tag":"tun-in","interface_name":"polaris-tun0","address":["172.19.0.1/16"],"auto_route":true,"linux_resolved_external":true,"strict_route":true,"include_interface":["lo"]}]`
	const full = `[{"type":"tun","tag":"tun-in","interface_name":"polaris-tun0","address":["172.19.0.1/16"],"auto_route":true,"linux_resolved_external":true,"strict_route":true,"auto_redirect":true,"include_mac_address":["02:00:00:00:00:0a"]}]`
	for _, c := range []struct {
		before, after string
		want          bool
	}{
		{degraded, full, true},
		{full, degraded, true},
		{full, strings.Replace(full, "include_mac_address", "exclude_mac_address", 1), true},
		{degraded, strings.Replace(degraded, `"strict_route":true`, `"strict_route":false`, 1), true},
		{degraded, strings.Replace(degraded, `}]`, `,"route_exclude_address":["10.0.0.0/8"]}]`, 1), true},
		{degraded, strings.Replace(degraded, `}]`, `,"mtu":1500}]`, 1), false},
		{degraded, strings.Replace(degraded, `["172.19.0.1/16"]`, `["172.19.0.1/16","fdfe:dcba:9876::1/126"]`, 1), false},
		{degraded, strings.Replace(degraded, `"auto_route":true`, `"auto_route":false`, 1), false},
		{degraded, strings.Replace(degraded, `}]`, `,"udp_mapping":"endpoint_independent"}]`, 1), false},
		{degraded, strings.Replace(degraded, `"linux_resolved_external":true,`, ``, 1), false},
		{degraded, strings.Replace(degraded, `"linux_resolved_external":true`, `"linux_resolved_external":false`, 1), false},
	} {
		if got := runtimeClientInboundChangesFor("linux", []byte(c.before), []byte(c.after), 1); got != c.want {
			t.Fatalf("classified %v, want %v: %s -> %s", got, c.want, c.before, c.after)
		}
	}
	// Without the external resolved owner, device fields keep in-place replacement.
	plain := strings.Replace(degraded, `"linux_resolved_external":true,`, ``, 1)
	if !runtimeClientInboundChangesFor("linux", []byte(plain), []byte(strings.Replace(plain, `}]`, `,"mtu":1500}]`, 1)), 1) {
		t.Fatal("plain Linux TUN lost in-place device replacement")
	}
	for _, platform := range []string{"windows", "darwin", "android", "ios"} {
		before := `[{"type":"tun","tag":"tun-in","address":["172.19.0.1/16"],"auto_route":true,"linux_resolved_external":true}]`
		if runtimeClientInboundChangesFor(platform, []byte(before), []byte(strings.Replace(before, `}]`, `,"strict_route":true}]`, 1)), 1) {
			t.Fatal("linux_resolved_external admitted on", platform)
		}
	}
}

func runtimeClientFreePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// These tests exercise actual Box construction, public policy Plan, Apply and
// real local socket staging. They neither start Core TUN nor certify OS proxy.
func TestRuntimeClientMixedPublicPlanAndOccupiedPortRollback(t *testing.T) {
	for _, occupied := range []bool{false, true} {
		t.Run(fmt.Sprint(occupied), func(t *testing.T) {
			f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "client.test"), nil)
			mixed.RegisterInbound(service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry))
			oldPort := runtimeClientFreePort(t)
			var oldOptions option.HTTPMixedInboundOptions
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"listen":"127.0.0.1","listen_port":%d}`, oldPort)), &oldOptions); err != nil {
				t.Fatal(err)
			}
			options.Inbounds = []option.Inbound{{Type: C.TypeMixed, Tag: "mixed-in", Options: &oldOptions}}
			instance, err := New(options)
			if err != nil {
				t.Fatal(err)
			}
			f.box = instance
			t.Cleanup(func() { _ = instance.CloseWithResult() })
			f.start(t)
			expected := f.identity()
			newPort := runtimeClientFreePort(t)
			if occupied {
				holder, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer holder.Close()
				newPort = holder.Addr().(*net.TCPAddr).Port
			}
			var nextOptions option.HTTPMixedInboundOptions
			if err := json.Unmarshal([]byte(fmt.Sprintf(`{"listen":"127.0.0.1","listen_port":%d}`, newPort)), &nextOptions); err != nil {
				t.Fatal(err)
			}
			options.Inbounds = []option.Inbound{{Type: C.TypeMixed, Tag: "mixed-in", Options: &nextOptions}}
			encoded, err := json.MarshalContext(f.ctx, options.Options)
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := instance.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", expected, encoded, nil, RuntimeClientImpactPolicyLegacy)
			if err != nil || legacy.Applicable {
				t.Fatal("legacy consumer lost the old structural guard", err)
			}
			plan, err := instance.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", expected, encoded, nil, RuntimeClientImpactPolicyExplicit)
			if err != nil || !plan.Applicable || len(plan.Errors) != 0 {
				t.Fatal("client port not planned", plan, err)
			}
			request := RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest}
			result, err := instance.applyRuntimeConfig(context.Background(), "actor-a", request)
			if err != nil {
				t.Fatal(err)
			}
			if occupied {
				if result.Active != expected || strings.HasPrefix(result.State, "COMMITTED") {
					t.Fatal("occupied port published a candidate", result)
				}
				if result.State != "ABORTED_UNAPPLIED" && result.State != "ABORTING_UNAPPLIED" {
					t.Fatal("unexpected physical compensation outcome", result)
				}
				bindFailure := false
				for _, problem := range result.Errors {
					bindFailure = bindFailure || problem.Code == "LISTENER_BIND_FAILED"
				}
				if !bindFailure {
					t.Fatal("failure was not the actual exclusive listener bind", result)
				}
				restored, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", oldPort), time.Second)
				if err != nil {
					t.Fatal("original TCP ingress was not physically restored", err)
				}
				_ = restored.Close()
			} else if result.Active.Revision != expected.Revision+1 {
				t.Fatal("successful candidate not published", result)
			}
		})
	}
}

func TestRuntimeClientCanaryUsesCanonicalListableAndClosedDNSPrefix(t *testing.T) {
	f, _ := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "canary.test"), nil)
	direct.RegisterInbound(service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry))
	wireguard.RegisterEndpoint(service.FromContext[adapter.EndpointRegistry](f.ctx).(*endpoint.Registry))
	valid := `{"inbounds":[{"type":"direct","tag":"np-probe-in","listen":"127.0.0.1","listen_port":12345,"network":"udp"}],"route":{"rules":[{"inbound":["np-probe-in"],"action":"hijack-dns"}]},"dns":{"rules":[{"inbound":["np-probe-in"],"domain":["p0.np-canary.polaris.invalid"],"action":"predefined","rcode":"NOERROR","answer":["p0.np-canary.polaris.invalid. IN A 127.0.0.1"]},{"inbound":["np-probe-in"],"action":"predefined","rcode":"REFUSED"}]}}`
	wifiPrefix := strings.Replace(valid, `"action":"predefined","rcode":"NOERROR"`, `"query_type":["A"],"wifi_ssid":["Hospital"," Cafe "],"action":"predefined","rcode":"NOERROR"`, 1)
	wifiFallback := `{"inbound":["np-probe-in"],"domain":["p0.np-canary.polaris.invalid"],"query_type":["A"],"action":"predefined","rcode":"SERVFAIL"}`
	wifi := strings.Replace(wifiPrefix, `{"inbound":["np-probe-in"],"action":"predefined","rcode":"REFUSED"}`, wifiFallback+`,{"inbound":["np-probe-in"],"action":"predefined","rcode":"REFUSED"}`, 1)
	withMeshPrefix := func(section, rule string) string {
		content := strings.Replace(valid, `"inbounds":`, `"endpoints":[{"type":"wireguard","tag":"mesh-endpoint"}],"inbounds":`, 1)
		head := `"` + section + `":{"rules":[`
		return strings.Replace(content, head, head+rule+",", 1)
	}
	for _, test := range []struct {
		name, content string
		valid         bool
	}{
		{"generator", valid, true},
		{"SSID generator", wifi, true},
		{"SSID missing fallback", wifiPrefix, false},
		{"SSID unconfirmed as negative", strings.Replace(wifi, `"SERVFAIL"`, `"NXDOMAIN"`, 1), false},
		{"SSID wrong answer", strings.Replace(wifi, `A 127.0.0.1`, `A 127.0.0.2`, 1), false},
		{"SSID empty value", strings.Replace(wifi, `"Hospital"`, `""`, 1), false},
		{"SSID inverted condition", strings.Replace(wifi, `"wifi_ssid":`, `"invert":true,"wifi_ssid":`, 1), false},
		{"missing refused", strings.Replace(valid, `,"rcode":"REFUSED"`, "", 1), false},
		{"wrong route", strings.Replace(valid, "hijack-dns", "reject", 1), false},
		{"foreign domain", strings.ReplaceAll(valid, "p0.np-canary.polaris.invalid", "external.example"), false},
		{"public UDP", strings.Replace(valid, "127.0.0.1", "0.0.0.0", 1), false},
		{"inverted ingress", withMeshPrefix("route", `{"inbound":"mesh-endpoint","invert":true,"action":"reject","no_drop":true}`), false},
		{"mixed ingress", withMeshPrefix("route", `{"inbound":["mesh-endpoint","np-probe-in"],"action":"reject","no_drop":true}`), false},
		{"unknown ingress", withMeshPrefix("route", `{"inbound":"unrelated","action":"reject","no_drop":true}`), false},
		{"wide DNS", withMeshPrefix("dns", `{"query_type":"A","action":"reject","no_drop":true}`), false},
		{"unknown DNS shape", withMeshPrefix("dns", `{"inbound":"mesh-endpoint","action":"reject","no_drop":true,"clash_mode":"Direct"}`), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var next option.Options
			if err := json.UnmarshalContext(f.ctx, []byte(test.content), &next); err != nil {
				t.Fatal(err)
			}
			if got := len(runtimeClientCanaryProblems(f.ctx, next)) == 0; got != test.valid {
				t.Fatal("canary route/REFUSED custody mismatch", got)
			}
		})
	}
}

// Exercise the real direct UDP listener, graph route hijack and DNS prefix
// when adding and retiring the only canary.
func TestRuntimeFirstClientCanaryPublicPlanPublishesClosedDNSIngress(t *testing.T) {
	t.Run("standalone", func(t *testing.T) { runRuntimeClientCanaryPublicPlan(t, false, false) })
	t.Run("behind_mesh_ingress_policy", func(t *testing.T) { runRuntimeClientCanaryPublicPlan(t, true, false) })
	t.Run("ssid_add_migrate_and_remove", func(t *testing.T) { runRuntimeClientCanaryPublicPlan(t, false, true) })
}

func runRuntimeClientCanaryPublicPlan(t *testing.T, meshPolicy, wifiCanary bool) {
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "canary.test"), nil)
	known := adapter.WIFIState{SSID: "other"}.WithSSID(" Side ")
	wifi := &runtimeProvisionWIFIPlatform{state: known}
	if wifiCanary {
		f.ctx = service.ContextWith[adapter.PlatformInterface](f.ctx, wifi)
		options.Context = f.ctx
	}
	registry := service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry)
	direct.RegisterInbound(registry)
	mixed.RegisterInbound(registry)
	options.Outbounds = append(options.Outbounds, option.Outbound{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}})
	options.Route.Final = "direct"
	mixedPort := runtimeClientFreePort(t)
	options.Inbounds = []option.Inbound{{Type: C.TypeMixed, Tag: "mixed-in", Options: clientShapeMixedOptions(t, "127.0.0.1", mixedPort)}}
	routeHead, dnsHead := 0, 0
	if meshPolicy {
		wireguard.RegisterEndpoint(service.FromContext[adapter.EndpointRegistry](f.ctx).(*endpoint.Registry))
		options.Endpoints = []option.Endpoint{{Type: C.TypeWireGuard, Tag: "mesh-endpoint", Options: &option.WireGuardEndpointOptions{
			Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, PrivateKey: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", OnDemand: true,
		}}}
		// App apply_mesh_inbound_policies output: local grant, endpoint
		// terminal rejection, and its independent DNS terminal rejection.
		var route []option.Rule
		var dns []option.DNSRule
		if err := json.Unmarshal([]byte(`[
			{"inbound":["mesh-endpoint"],"source_ip_cidr":["192.0.2.2/32"],"ip_cidr":["127.0.0.1/32","::1/128"],"network":["tcp"],"port":[443],"action":"route","outbound":"direct"},
			{"inbound":["mesh-endpoint"],"ip_cidr":["127.0.0.0/8","::1/128","::ffff:127.0.0.0/104","0.0.0.0/32","::/128","::ffff:0.0.0.0/128"],"action":"reject","no_drop":true},
			{"inbound":["mesh-endpoint"],"action":"reject","no_drop":true}
		]`), &route); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(`[{"inbound":["mesh-endpoint"],"action":"reject","method":"default","no_drop":true}]`), &dns); err != nil {
			t.Fatal(err)
		}
		options.Route.Rules = append(route, options.Route.Rules...)
		options.DNS.Rules = append(dns, options.DNS.Rules...)
		routeHead, dnsHead = len(route), len(dns)
	}
	original, err := json.MarshalContext(f.ctx, options.Options)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	f.box = instance
	t.Cleanup(func() { _ = instance.CloseWithResult() })
	f.start(t)
	oldLease, oldView := f.acquire(t)
	defer oldLease.Release()
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.LocalAddr().(*net.UDPAddr).Port
	var root map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(original, &root); err != nil {
		t.Fatal(err)
	}
	var inbounds []stdjson.RawMessage
	if err := stdjson.Unmarshal(root["inbounds"], &inbounds); err != nil {
		t.Fatal(err)
	}
	canary := func(port int) stdjson.RawMessage {
		return stdjson.RawMessage(fmt.Sprintf(`{"type":"direct","tag":"np-probe-in","listen":"127.0.0.1","listen_port":%d,"network":"udp"}`, port))
	}
	root["inbounds"], _ = stdjson.Marshal(append(inbounds, canary(port)))
	prepend := func(key string, preceding int, prefix []stdjson.RawMessage) {
		var object map[string]stdjson.RawMessage
		if err := stdjson.Unmarshal(root[key], &object); err != nil {
			t.Fatal(err)
		}
		var previous []stdjson.RawMessage
		_ = stdjson.Unmarshal(object["rules"], &previous)
		object["rules"], _ = stdjson.Marshal(slices.Insert(previous, preceding, prefix...))
		root[key], _ = stdjson.Marshal(object)
	}
	prepend("route", routeHead, []stdjson.RawMessage{stdjson.RawMessage(`{"inbound":["np-probe-in"],"action":"hijack-dns"}`)})
	baseDNS := root["dns"]
	prepend("dns", dnsHead, []stdjson.RawMessage{
		stdjson.RawMessage(`{"inbound":["np-probe-in"],"domain":["p0.np-canary.polaris.invalid"],"action":"predefined","rcode":"NOERROR","answer":["p0.np-canary.polaris.invalid. IN A 127.0.0.1"]}`),
		stdjson.RawMessage(`{"inbound":["np-probe-in"],"action":"predefined","rcode":"REFUSED"}`),
	})
	legacyDNS := root["dns"]
	if wifiCanary {
		root["dns"] = baseDNS
		prepend("dns", dnsHead, []stdjson.RawMessage{
			stdjson.RawMessage(`{"inbound":["np-probe-in"],"domain":["p0.np-canary.polaris.invalid"],"query_type":["A"],"wifi_ssid":[" Side "],"action":"predefined","rcode":"NOERROR","answer":["p0.np-canary.polaris.invalid. IN A 127.0.0.1"]}`),
			stdjson.RawMessage(`{"inbound":["np-probe-in"],"domain":["p0.np-canary.polaris.invalid"],"query_type":["A"],"action":"predefined","rcode":"SERVFAIL"}`),
			stdjson.RawMessage(`{"inbound":["np-probe-in"],"action":"predefined","rcode":"REFUSED"}`),
		})
	}
	content, err := stdjson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := instance.PlanRuntimeConfig(context.Background(), "actor-a", f.identity(), content)
	if err != nil || legacy.Applicable {
		t.Fatal("legacy gained a new canary", legacy, err)
	}
	planFor := func(content []byte, confirm bool) RuntimeConfigPlan {
		t.Helper()
		plan, err := instance.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", f.identity(), content, nil, RuntimeClientImpactPolicyExplicit)
		if err != nil || !plan.Applicable || plan.ImpactConfirmationRequired != confirm {
			t.Fatal("unexpected canary plan or confirmation requirement", plan, err)
		}
		return plan
	}
	apply := func(plan RuntimeConfigPlan) RuntimeConfigOperation {
		t.Helper()
		request := RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest}
		operation, err := instance.ApplyRuntimeConfig(context.Background(), "actor-a", request)
		if err != nil {
			t.Fatal(err)
		}
		return operation
	}
	blocked := planFor(content, false)
	operation := apply(blocked)
	if operation.Active != blocked.Expected || !strings.HasSuffix(operation.State, "UNAPPLIED") ||
		!slices.ContainsFunc(operation.Errors, func(problem RuntimePlanError) bool { return problem.Code == "LISTENER_BIND_FAILED" }) {
		t.Fatal("occupied UDP canary did not fail without publishing", operation)
	}
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	plan := planFor(content, false)
	if runtimeAcceptedListenerReconnect(plan.Impacts) {
		t.Fatal("first canary authorized replacing existing ingress", plan.Impacts)
	}
	if operation := apply(plan); operation.Active.Revision != plan.Expected.Revision+1 {
		t.Fatal("canary not published", operation)
	}
	newLease, newView := f.acquire(t)
	mixedID := newView.componentIDs["inbound:mixed-in"]
	originalCanary, ok := newView.inbounds.Get("np-probe-in")
	newLease.Release()
	if mixedID == (adapter.RuntimeResourceID{}) || mixedID != oldView.componentIDs["inbound:mixed-in"] {
		t.Fatal("first canary replaced an unrelated listener")
	}
	if !ok {
		t.Fatal("published canary has no live owner")
	}
	originalSocket := originalCanary.(inbound.RuntimePreparedInbound).RuntimeListeners()[0]
	client := &mdns.Client{Net: "udp", Timeout: time.Second}
	canaryRcode := mdns.RcodeSuccess
	checkCanary := func() {
		t.Helper()
		for _, row := range []struct {
			name  string
			rcode int
		}{{"p0.np-canary.polaris.invalid.", canaryRcode}, {"foreign.example.", mdns.RcodeRefused}} {
			message := new(mdns.Msg)
			message.SetQuestion(row.name, mdns.TypeA)
			answer, _, err := client.Exchange(message, fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil || answer == nil || answer.Rcode != row.rcode {
				t.Fatal("published canary escaped closed DNS prefix", answer, err)
			}
		}
	}
	checkCanary()
	if wifiCanary {
		wifiDNS := root["dns"]
		for _, section := range []stdjson.RawMessage{legacyDNS, wifiDNS} {
			root["dns"] = section
			config, _ := stdjson.Marshal(root)
			plan := planFor(config, false)
			if op := apply(plan); op.Active.Revision != plan.Expected.Revision+1 {
				t.Fatal("legacy/SSID canary migration did not publish", op)
			}
			lease, view := f.acquire(t)
			after, _ := view.inbounds.Get("np-probe-in")
			directID := view.componentIDs["outbound:direct"]
			lease.Release()
			if after != originalCanary {
				t.Fatal("changing the canary matcher replaced its listener")
			}
			if directID != oldView.componentIDs["outbound:direct"] {
				t.Fatal("changing the canary SSID matcher rebuilt the direct outbound")
			}
			checkCanary()
		}
		identity := f.identity()
		for _, row := range []struct {
			state adapter.WIFIState
			rcode int
		}{{adapter.WIFIState{}, mdns.RcodeServerFailure}, {adapter.WIFIState{SSIDComplete: true}, mdns.RcodeNameError}, {known, mdns.RcodeSuccess}} {
			wifi.access.Lock()
			wifi.state = row.state
			wifi.access.Unlock()
			instance.Network().UpdateWIFIState(context.Background())
			canaryRcode = row.rcode
			checkCanary()
			if f.identity() != identity {
				t.Fatal("Wi-Fi observation changed the active config generation")
			}
		}
	}
	root["inbounds"], _ = stdjson.Marshal(append(inbounds, canary(port%65535+1)))
	replacement, err := stdjson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	planFor(replacement, true)
	mixedChanged := options.Options
	mixedChanged.Inbounds = []option.Inbound{{Type: C.TypeMixed, Tag: "mixed-in", Options: clientShapeMixedOptions(t, "127.0.0.1", runtimeClientFreePort(t))}}
	planFor(runtimeResourceEncode(t, f, mixedChanged), true)
	root["inbounds"], _ = stdjson.Marshal(inbounds)
	retainedRules, err := stdjson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	planFor(retainedRules, true)
	var prior, target map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(original, &target); err != nil {
		t.Fatal(err)
	}
	if err := stdjson.Unmarshal([]byte(strings.Replace(string(content), `"domain":`, `"invert":true,"domain":`, 1)), &prior); err != nil {
		t.Fatal(err)
	}
	if runtimeOnlyRemovesClientCanary(prior, target) {
		t.Fatal("inverted old DNS rule acquired private retirement by tag")
	}
	var route map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(target["route"], &route); err != nil {
		t.Fatal(err)
	}
	route["auto_detect_interface"] = stdjson.RawMessage(`true`)
	target["route"], _ = stdjson.Marshal(route)
	mixedRoute, _ := stdjson.Marshal(target)
	routePlan, err := instance.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", f.identity(), mixedRoute, nil, RuntimeClientImpactPolicyExplicit)
	if err != nil || routePlan.Applicable || !slices.ContainsFunc(routePlan.Errors, func(problem RuntimePlanError) bool {
		return problem.Path == "route.auto_detect_interface"
	}) {
		t.Fatal("canary removal bypassed an independent structural route change", routePlan, err)
	}

	address := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	held := clientShapeOpenTunnel(t, "tcp4", address)
	held.exchange(t, "before canary retirement")
	withdrawal := planFor(original, false)
	lease, beforeWithdrawal := f.acquire(t)
	sitesID := beforeWithdrawal.componentIDs["rule-set:sites"]
	lease.Release()
	next := withdrawal.Expected
	next.Revision++
	next.EffectiveDigest = withdrawal.CandidateDigest
	ctx := runtimeContextWithClientImpactPolicy(context.Background(), RuntimeClientImpactPolicyExplicit)
	prepared, err := instance.prepareRuntimeGraphWithSelections(ctx, next, options.Options, nil, original)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.abort()
	if id := prepared.view.componentIDs["rule-set:sites"]; id != sitesID || id == (adapter.RuntimeResourceID{}) {
		t.Fatalf("withdrawing a canary rebuilt the unchanged domain rule-set: %v -> %v", sitesID, id)
	}
	if id := prepared.view.componentIDs["outbound:direct"]; id != oldView.componentIDs["outbound:direct"] {
		t.Fatal("withdrawing a canary rebuilt the direct outbound")
	}
	if err := instance.stageRuntimeIngress(ctx, prepared, withdrawal.Impacts); err != nil {
		t.Fatal("stage the withdrawal without reconnect permission", err)
	}
	if phase := originalSocket.RuntimeStatus().Phase; phase != "paused" {
		t.Fatal("withdrawal did not stage the old native socket", phase)
	}
	prepared.abort()
	if r := prepared.listenerRestoration; r == nil || !r.Restored || r.LocalReconnect || f.identity() != withdrawal.Expected {
		t.Fatal("pre-publication abort did not preserve the previous graph and socket", r)
	}
	checkCanary()
	held.exchange(t, "after aborted canary retirement")

	if operation := apply(withdrawal); operation.Active != next || !strings.HasPrefix(operation.State, "COMMITTED") {
		t.Fatal("canary retirement did not publish", operation)
	}
	finalLease, finalView := f.acquire(t)
	defer finalLease.Release()
	if _, exists := finalView.inbounds.Get("np-probe-in"); exists || finalView.componentIDs["inbound:mixed-in"] != mixedID {
		t.Fatal("withdrawal retained the canary or replaced an unrelated listener")
	}
	rebound, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal("cannot rebind retired canary's exact UDP port", err)
	}
	if err := rebound.Close(); err != nil {
		t.Fatal(err)
	}
	held.exchange(t, "after committed canary retirement")
	held.finish(t)
	fresh := clientShapeOpenTunnel(t, "tcp4", address)
	fresh.exchange(t, "new connection after canary retirement")
	fresh.finish(t)
	readded := planFor(content, false)
	if operation := apply(readded); operation.Active.Revision != readded.Expected.Revision+1 {
		t.Fatal("canary could not restart on the same UDP port", operation)
	}
	checkCanary()
}

func TestRuntimeClientTunRejectsUnimplementedFieldsDespiteStableTag(t *testing.T) {
	for _, field := range []string{"stack", "netns", "route_address_set", "dns_address", "include_uid", "include_package", "gso", "multi_queue"} {
		var item map[string]stdjson.RawMessage
		_ = stdjson.Unmarshal([]byte(`{"type":"tun","tag":"tun-in","address":"172.19.0.1/16","auto_route":true}`), &item)
		item[field] = stdjson.RawMessage(`true`)
		if runtimeClientTunShape(item, "linux") {
			t.Fatal("unsupported field acquired physical migration via tag", field)
		}
	}
}

func TestRuntimeSOCKSTargetsShareOutboundSocket(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1"} {
		t.Run(address, func(t *testing.T) {
			ip := netip.MustParseAddr(address)
			listen := func() (*net.UDPConn, uint16) {
				conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				return conn, conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
			}
			// Each target answers with the source port it observed.
			targets := make([]uint16, 8)
			for index := range targets {
				conn, port := listen()
				targets[index] = port
				go func() {
					for {
						_, source, err := conn.ReadFromUDPAddrPort(make([]byte, 64))
						if err != nil {
							return
						}
						_, _ = conn.WriteToUDPAddrPort(binary.BigEndian.AppendUint16(nil, source.Port()), source)
					}
				}()
			}
			inboundPort := runtimeClientFreePort(t)
			config := func(other ...uint16) []byte {
				ports, _ := stdjson.Marshal(other)
				return fmt.Appendf(nil, `{
					"log": {"disabled": true},
					"inbounds": [{"type": "mixed", "tag": "in", "listen": %q, "listen_port": %d}],
					"outbounds": [
						{"type": "direct", "tag": "a"}, {"type": "direct", "tag": "b"}, {"type": "direct", "tag": "other"},
						{"type": "selector", "tag": "pick", "outbounds": ["a", "b"], "interrupt_exist_connections": true}
					],
					"route": {"final": "pick", "rules": [{"action": "sniff"}, {"port": %s, "outbound": "other"}]}
				}`, address, inboundPort, ports)
			}
			f, options := newRuntimeTestConstruction(t, []byte("{}"), nil)
			mixed.RegisterInbound(service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry))
			if err := json.UnmarshalContext(f.ctx, config(targets[4], targets[5]), &options.Options); err != nil {
				t.Fatal(err)
			}
			instance, err := New(options)
			if err != nil {
				t.Fatal(err)
			}
			f.box = instance
			defer instance.CloseWithResult()
			f.start(t)

			control, err := net.Dial("tcp", netip.AddrPortFrom(ip, uint16(inboundPort)).String())
			if err != nil {
				t.Fatal(err)
			}
			defer control.Close()
			response, err := socks.ClientHandshake5(control, socks5.CommandUDPAssociate, M.SocksaddrFrom(ip, 0), "", "")
			if err != nil {
				t.Fatal(err)
			}
			client, _ := listen()
			receive := func() (netip.AddrPort, uint16) {
				t.Helper()
				_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
				packet := make([]byte, 64)
				n, _, err := client.ReadFromUDPAddrPort(packet)
				if err != nil {
					t.Fatal(err)
				}
				source, _ := netip.AddrFromSlice(packet[4 : n-4])
				return netip.AddrPortFrom(source, binary.BigEndian.Uint16(packet[n-4:])), binary.BigEndian.Uint16(packet[n-2:])
			}
			// Send to all targets before reading, so that new ones arrive together.
			// No system sends to port 0, which must not cost the others their socket.
			ports := func(indexes ...int) []uint16 {
				t.Helper()
				unreachable := append([]byte{0, 0, 0, map[bool]byte{true: 1, false: 4}[ip.Is4()]}, ip.AsSlice()...)
				if _, err := client.WriteToUDPAddrPort(append(unreachable, 0, 0, 'x'), response.Bind.AddrPort()); err != nil {
					t.Fatal(err)
				}
				for _, index := range indexes {
					header := append([]byte{0, 0, 0, map[bool]byte{true: 1, false: 4}[ip.Is4()]}, ip.AsSlice()...)
					packet := append(binary.BigEndian.AppendUint16(header, targets[index]), "query"...)
					if index == 3 { // STUN server, which must see the port that peers do
						packet = append(packet[:len(header)+2], append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)...)
					}
					if _, err := client.WriteToUDPAddrPort(packet, response.Bind.AddrPort()); err != nil {
						t.Fatal(err)
					}
				}
				result := make([]uint16, len(indexes))
				for range indexes {
					source, port := receive()
					position := slices.IndexFunc(indexes, func(index int) bool { return source == netip.AddrPortFrom(ip, targets[index]) })
					if position < 0 || result[position] != 0 {
						t.Fatalf("unexpected or repeated reply from %v", source)
					}
					result[position] = port
				}
				return result
			}
			same := func(ports []uint16) uint16 {
				t.Helper()
				if len(slices.Compact(slices.Clone(ports))) != 1 {
					t.Fatalf("targets on one route observed source ports %v", ports)
				}
				return ports[0]
			}
			observed := ports(0, 1, 2, 3, 4, 5)
			picked, other := same(observed[:4]), same(observed[4:])
			if picked == other {
				t.Fatal("targets on different routes share a source port")
			}
			stranger, strangerPort := listen()
			if _, err := stranger.WriteToUDPAddrPort([]byte{0, 7}, netip.AddrPortFrom(ip, picked)); err != nil {
				t.Fatal(err)
			}
			if source, payload := receive(); source != netip.AddrPortFrom(ip, strangerPort) || payload != 7 {
				t.Fatalf("third party reply: %v %d", source, payload)
			}

			// Existing targets stay, new ones follow the applied rules.
			_, request := f.plan(t, config(targets[4], targets[6]))
			if _, err := instance.ApplyRuntimeConfig(t.Context(), "actor-a", request); err != nil {
				t.Fatal(err)
			}
			if observed = ports(0, 5, 6, 7); observed[0] != picked || observed[1] != other || observed[2] != other || observed[3] != picked {
				t.Fatalf("after apply: %v, want %d and %d", observed, picked, other)
			}

			// A node change closes the shared session. Its targets meet again in
			// one new session, while the other route keeps its socket.
			selector, _ := instance.Outbound().Outbound("pick")
			if !selector.(interface{ SelectOutbound(string) bool }).SelectOutbound("b") {
				t.Fatal("selection rejected")
			}
			observed = ports(0, 1, 2, 3, 7, 5)
			if switched := same(observed[:5]); switched == picked || observed[5] != other {
				t.Fatalf("after selection: %v, before %d and %d", observed, picked, other)
			}
		})
	}
}

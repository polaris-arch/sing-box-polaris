package boxruntime

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	mdns "github.com/miekg/dns"
)

func runtimeWithIdleBoundOutbound(content []byte) []byte {
	return bytes.Replace(content, []byte(`{"type":"selector"`), []byte(`{"type":"socks","tag":"idle","server":"192.0.2.3","server_port":1080,"bind_interface":"fixture-offline"}, {"type":"selector"`), 1)
}

func TestRuntimeRuleEditsWithOfflineBoundOutbound(t *testing.T) {
	if !C.IsLinux || C.IsAndroid {
		t.Skip("isolated desktop interface inventory")
	}
	withIdle := runtimeWithIdleBoundOutbound
	original := runtimeTestConfig(1080, "before.test")
	ruleEdit := withIdle(runtimeTestConfig(1080, "after.test"))
	seed := filepath.Join(t.TempDir(), "seed.json")
	if err := os.WriteFile(seed, []byte(`{"version":3,"rules":[{"domain":["seed.test"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withDownload := func(base []byte) []byte {
		source := fmt.Sprintf(`"rule_set":[{"type":"remote","tag":"extra","format":"source","url":"http://127.0.0.1:1/extra.json","http_client":{"detour":"idle"},"initial_path":%q},`, seed)
		return bytes.Replace(base, []byte(`"rule_set":[`), []byte(source), 1)
	}
	for _, tc := range []struct {
		name       string
		initial    []byte
		next       []byte
		downBefore bool
		reject     bool
	}{
		{"unused before Plan", withIdle(original), ruleEdit, true, false},
		{"unused before Apply", withIdle(original), ruleEdit, false, false},
		{"rule-set download before Apply", withDownload(withIdle(original)), withDownload(ruleEdit), false, true},
		{"new bound outbound", original, ruleEdit, true, true},
		{"replaced bound outbound", withIdle(original), bytes.Replace(ruleEdit, []byte(`"server":"192.0.2.3","server_port":1080`), []byte(`"server":"192.0.2.3","server_port":1081`), 1), true, true},
		{"selected before Plan", withIdle(original), bytes.Replace(ruleEdit, []byte(`"outbound":"select"`), []byte(`"outbound":"idle"`), 1), true, true},
		{"selected before Apply", withIdle(original), bytes.Replace(ruleEdit, []byte(`"outbound":"select"`), []byte(`"outbound":"idle"`), 1), false, true},
		{"selector member", withIdle(original), bytes.Replace(ruleEdit, []byte(`"outbounds":["a","b"]`), []byte(`"outbounds":["a","b","idle"]`), 1), true, true},
		{"referenced detour", withIdle(original), bytes.Replace(ruleEdit, []byte(`"tag":"a"`), []byte(`"tag":"a","detour":"idle"`), 1), true, true},
		{"invalid detour", withIdle(original), bytes.Replace(ruleEdit, []byte(`"tag":"a"`), []byte(`"tag":"a","detour":"missing"`), 1), true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRuntimeTestFixture(t, tc.initial, nil)
			f.start(t)
			finder := f.box.network.InterfaceFinder().(*control.DefaultInterfaceFinder)
			setUp := func(up bool) {
				var flags net.Flags
				if up {
					flags = net.FlagUp
				}
				finder.UpdateInterfaces([]control.Interface{{Index: 41000, Name: "fixture-offline", Flags: flags}})
			}
			setUp(!tc.downBefore)
			lease, view := f.acquire(t)
			id := view.componentIDs["outbound:idle"]
			lease.Release()
			plan, err := f.box.planRuntimeConfig(t.Context(), "actor-a", f.identity(), tc.next)
			if err != nil {
				t.Fatal(err)
			}
			if tc.downBefore && tc.reject {
				code := "INTERFACE_UNAVAILABLE"
				if tc.name == "invalid detour" {
					code = "INVALID_DEPENDENCY_GRAPH"
				}
				if plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != code {
					t.Fatalf("expected binding rejection, got %+v", plan)
				}
				return
			}
			if !plan.Applicable {
				t.Fatalf("unexpected plan rejection: %+v", plan.Errors)
			}
			setUp(false)
			operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{
				ContractVersion: RuntimeConfigContractVersion, TransactionID: plan.TransactionID, PlanID: plan.PlanID,
				Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
			})
			if err != nil {
				t.Fatal(err)
			}
			if applied := operation.Active.Revision == plan.Expected.Revision+1; applied == tc.reject {
				t.Fatalf("unexpected Apply outcome: %+v", operation)
			}
			if tc.reject && (len(operation.Errors) == 0 || operation.Errors[0].Code != "PREPARATION_FAILED") {
				t.Fatalf("expected preparation failure: %+v", operation)
			}
			activeLease, active := f.acquire(t)
			defer activeLease.Release()
			if active.componentIDs["outbound:idle"] != id {
				t.Fatal("unchanged binding resource was replaced")
			}
		})
	}
}

type runtimeProvisionWIFIPlatform struct {
	runtimeTestPlatform
	access sync.Mutex
	reads  int
	state  adapter.WIFIState
}

func (p *runtimeProvisionWIFIPlatform) ReadWIFIState(context.Context) adapter.WIFIState {
	p.access.Lock()
	defer p.access.Unlock()
	p.reads++
	return p.state
}

func (p *runtimeProvisionWIFIPlatform) snapshot() (adapter.WIFIState, int) {
	p.access.Lock()
	defer p.access.Unlock()
	return p.state, p.reads
}

func runtimeProvisionCandidate(t *testing.T, routeFields map[string]stdjson.RawMessage) []byte {
	t.Helper()
	var root map[string]stdjson.RawMessage
	var route map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(runtimeTestConfig(1080, "provision.test"), &root); err != nil {
		t.Fatal(err)
	}
	if err := stdjson.Unmarshal(root["route"], &route); err != nil {
		t.Fatal(err)
	}
	maps.Copy(route, routeFields)
	root["route"], _ = stdjson.Marshal(route)
	content, err := stdjson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func runtimeProvisionWIFIFixture(t *testing.T, content []byte) (*runtimeTestFixture, *runtimeProvisionWIFIPlatform) {
	t.Helper()
	if content == nil {
		content = runtimeTestConfig(1080, "provision.test")
	}
	f, options := newRuntimeTestConstruction(t, content, nil)
	platform := &runtimeProvisionWIFIPlatform{state: adapter.WIFIState{SSID: "fresh-ssid", BSSID: "02:00:00:00:00:01"}}
	f.ctx = service.ContextWith[adapter.PlatformInterface](f.ctx, platform)
	options.Context = f.ctx
	instance, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	f.box = instance
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := instance.closeRuntimeResourcesContext(ctx); err != nil {
			t.Error(err)
			return
		}
		if err := instance.CloseWithResult(); err != nil {
			t.Error(err)
		}
	})
	f.start(t)
	return f, platform
}

func TestRuntimeFirstWIFIPublicPlanApplyUsesFreshPlatformReader(t *testing.T) {
	f, platform := runtimeProvisionWIFIFixture(t, nil)
	content := runtimeProvisionCandidate(t, map[string]stdjson.RawMessage{
		"rules": []byte(`[
			{"wifi_ssid":[""],"action":"reject"},
			{"wifi_ssid":[""],"wifi_bssid":[""],"action":"reject"},
			{"wifi_ssid":[" Side "],"wifi_bssid":["02:00:00:00:00:01"],"domain":["pair.test"],"action":"reject"},
			{"rule_set":["legacy-wifi-pair"],"domain":["headless.test"],"action":"reject"},
			{"wifi_ssid":[" Side "],"domain":["sample.test"],"action":"reject"}
		]`),
		"rule_set": []byte(`[{"type":"inline","tag":"legacy-wifi-pair","rules":[{"wifi_ssid":[" Side "],"wifi_bssid":["02:00:00:00:00:01"]}]}]`),
	})
	var root, dnsConfig map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(content, &root); err != nil {
		t.Fatal(err)
	}
	if err := stdjson.Unmarshal(root["dns"], &dnsConfig); err != nil {
		t.Fatal(err)
	}
	dnsConfig["rules"] = []byte(`[
		{"wifi_ssid":[" Side "],"wifi_bssid":["02:00:00:00:00:01"],"domain":["pair.test"],"action":"predefined","answer":["pair.test. IN A 192.0.2.1"]},
		{"wifi_ssid":[" Side "],"domain":["sample.test"],"action":"predefined","answer":["sample.test. IN A 192.0.2.1"]},
		{"query_type":["A"],"action":"predefined","answer":["fallback.test. IN A 192.0.2.2"]}
	]`)
	root["dns"], _ = stdjson.Marshal(dnsConfig)
	content, _ = stdjson.Marshal(root)
	_, reads := platform.snapshot()
	f.box.network.UpdateWIFIState(context.Background())
	_ = f.box.network.NetworkEnvironment()
	legacy, err := f.box.PlanRuntimeConfig(context.Background(), "actor-a", f.identity(), content)
	if err != nil || legacy.Applicable {
		t.Fatal("legacy first WIFI guard changed", legacy, err)
	}
	_, request := runtimeClientPlan(t, f, content)
	_, afterPlan := platform.snapshot()
	if reads != afterPlan {
		t.Fatal("Plan read native WIFI")
	}
	lease, err := f.box.runtime.store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	old := lease.View().(*runtimeView)
	op, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || op.Active.Revision != request.Expected.Revision+1 {
		t.Fatal(op, err)
	}
	state, afterApply := platform.snapshot()
	actual := f.box.network.WIFIState()
	if afterApply <= reads || !f.box.network.NeedWIFIState() || actual.SSID != state.SSID || actual.BSSID != adapter.NormalizeWIFIBSSID(state.BSSID) {
		t.Fatal("new demand consumed an unprovisioned cache", actual, afterApply, reads)
	}
	if old.platform.NeedWIFIState() {
		t.Fatal("private first WIFI changed retained graph demand")
	}
	activeLease, activeView := f.acquire(t)
	checkRoute := func(domain string, connected bool) {
		t.Helper()
		metadata := adapter.InboundContext{Network: "tcp", Destination: M.Socksaddr{Fqdn: domain, Port: 80}}
		result := f.box.Router().PreMatch(metadata, nil)
		defer result.Ownership.Release()
		want := adapter.PreMatchContinue
		if connected {
			want = adapter.PreMatchReject
		}
		if result.Action != want {
			t.Fatal("new route did not match the current association", domain, result)
		}
	}
	checkDNS := func(domain string, connected bool) {
		t.Helper()
		query := new(mdns.Msg).SetQuestion(domain+".", mdns.TypeA)
		reply, err := activeView.DNSRouter().Exchange(runtimeTestContext(t), query, adapter.DNSQueryOptions{})
		if err != nil || len(reply.Answer) != 1 {
			t.Fatal(reply, err)
		}
		wantIP := "192.0.2.2"
		if connected {
			wantIP = "192.0.2.1"
		}
		if got := reply.Answer[0].(*mdns.A).A.String(); got != wantIP || f.identity() != op.Active {
			t.Fatal("new DNS request did not use the same generation and association", domain, got, f.identity())
		}
	}
	checkRoute("sample.test", false)
	checkDNS("sample.test", false)
	environment := f.box.network.NetworkEnvironment()
	platform.access.Lock()
	platform.state = platform.state.WithSSID(" Side ").WithSSID(" Side ")
	platform.access.Unlock()
	f.box.network.UpdateWIFIState(context.Background())
	checkRoute("sample.test", true)
	checkDNS("sample.test", true)
	checkRoute("pair.test", false)
	checkDNS("pair.test", false)
	checkRoute("headless.test", false)
	if f.box.network.NetworkEnvironment() == environment || f.box.network.WIFIState().SSID != state.SSID {
		t.Fatal("secondary association did not update the cache environment immediately or changed the legacy primary")
	}
	platform.access.Lock()
	platform.state = adapter.WIFIState{SSID: " Side ", BSSID: state.BSSID}.WithSSID("fresh-ssid")
	platform.access.Unlock()
	f.box.network.UpdateWIFIState(context.Background())
	checkRoute("pair.test", true)
	checkDNS("pair.test", true)
	checkRoute("headless.test", true)
	platform.access.Lock()
	platform.state = adapter.WIFIState{}
	platform.access.Unlock()
	f.box.network.UpdateWIFIState(context.Background())
	checkRoute("sample.test", false)
	checkDNS("sample.test", false)
	activeLease.Release()
	// Removal retires the reader's graph owner; the original stable demand stays
	// false and the selected graph ceases to report a WIFI requirement.
	_, remove := runtimeClientPlan(t, f, runtimeTestConfig(1080, "provision.test"))
	removed, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", remove)
	if err != nil || removed.Active.Revision != op.Active.Revision+1 || f.box.network.NeedWIFIState() {
		t.Fatal("WIFI removal did not publish", removed, err)
	}
	_, afterRemoval := platform.snapshot()
	f.box.network.UpdateWIFIState(context.Background())
	_ = f.box.network.NetworkEnvironment()
	if _, readsNow := platform.snapshot(); readsNow != afterRemoval {
		t.Fatal("ordinary networking still read the WLAN provider after removal")
	}

	t.Run("retire_bootstrap_association", func(t *testing.T) {
		f, platform := runtimeProvisionWIFIFixture(t, content)
		if !f.box.network.WIFIState().HasSSID() {
			t.Fatal("the configured bootstrap did not read an association")
		}
		_, remove := runtimeClientPlan(t, f, runtimeTestConfig(1080, "provision.test"))
		if op, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", remove); err != nil || op.Active == remove.Expected {
			t.Fatal("remove the last initial Wi-Fi rule", op, err)
		}
		platform.access.Lock()
		platform.state = adapter.WIFIState{SSID: "new-association", SSIDComplete: true}
		platform.access.Unlock()
		_, before := platform.snapshot()
		f.box.network.UpdateWIFIState(context.Background())
		if _, now := platform.snapshot(); now != before || f.box.network.WIFIState().HasSSID() {
			t.Fatal("the retired stable association was read or remained visible")
		}
		_, restore := runtimeClientPlan(t, f, content)
		if op, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", restore); err != nil || op.Active == restore.Expected {
			t.Fatal("restore the Wi-Fi rule", op, err)
		}
		for range 4 {
			if f.box.network.WIFIState().SSID != "new-association" {
				t.Fatal("the next graph did not re-arm the reader for the current association")
			}
		}
		if _, now := platform.snapshot(); now != before+1 {
			t.Fatal("re-entering a stable Wi-Fi graph did not read exactly once", before, now)
		}
		platform.access.Lock()
		platform.state = adapter.WIFIState{}
		platform.access.Unlock()
		f.box.network.UpdateWIFIState(context.Background())
		if state, now := platform.snapshot(); state.HasSSID() || now != before+2 || f.box.network.WIFIState().HasSSID() {
			t.Fatal("the same update entry did not withdraw an unreadable association", state, now)
		}
	})
}

func TestRuntimeFirstWIFIAbortLeavesPublishedGraphAndReaderUnchanged(t *testing.T) {
	f, platform := runtimeProvisionWIFIFixture(t, nil)
	content := runtimeProvisionCandidate(t, map[string]stdjson.RawMessage{"rules": []byte("[{\"wifi_ssid\":[\"fresh-ssid\"],\"action\":\"route\",\"outbound\":\"select\"}]")})
	var root map[string]stdjson.RawMessage
	_ = stdjson.Unmarshal(content, &root)
	root["outbounds"] = []byte("[{\"type\":\"socks\",\"tag\":\"a\",\"server\":\"192.0.2.1\",\"server_port\":1081,\"version\":\"5\"},{\"type\":\"socks\",\"tag\":\"b\",\"server\":\"192.0.2.2\",\"server_port\":1080,\"version\":\"5\"},{\"type\":\"selector\",\"tag\":\"select\",\"outbounds\":[\"a\",\"b\"]}]")
	content, _ = stdjson.Marshal(root)
	_, request := runtimeClientPlan(t, f, content)
	f.setConstructorHook(func(o *runtimeTestSocks) error {
		o.startHook = func(stage adapter.StartStage) error {
			if stage == adapter.StartStateStart {
				return errors.New("fail after private platform Initialize")
			}
			return nil
		}
		return nil
	})
	_, before := platform.snapshot()
	operation, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	_, after := platform.snapshot()
	if err != nil || operation.Active != request.Expected || len(operation.Errors) == 0 || after <= before || f.box.network.NeedWIFIState() {
		t.Fatal("failed graph published or never prepared fresh WIFI", operation, err, after, before)
	}
}

func TestRuntimeFirstProcessRuleOnOpenDNSStream(t *testing.T) {
	if !runtimeCanPrepareProcessSearcher() {
		t.Skip("desktop process searcher")
	}
	config := func(rule, fallback string) []byte {
		return []byte(fmt.Sprintf(`{
			"log":{"disabled":true},
			"dns":{"servers":[{"type":"udp","tag":"resolver","server":"192.0.2.53"}],"rules":[
				%s{"domain":"owner.test","action":"predefined","rcode":"%s"}]},
			"outbounds":[{"type":"direct","tag":"direct"}],
			"route":{"rules":[{"port":53,"action":"hijack-dns"}]}
		}`, rule, fallback))
	}
	f := newRuntimeTestFixture(t, config("", "NOERROR"), nil)
	f.start(t)
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The platform fixture cannot attribute this local client.
		f.box.Router().RouteConnectionEx(f.box.runtime.ctx, server, adapter.InboundContext{
			Source: M.ParseSocksaddr("127.0.0.1:1234"), Destination: M.ParseSocksaddr("192.0.2.53:53"),
		}, nil)
	}()
	defer func() {
		client.Close()
		runtimeTestWait(t, done, "DNS stream")
	}()
	wire := &mdns.Conn{Conn: client}
	query := func(want int) {
		t.Helper()
		msg := new(mdns.Msg).SetQuestion("owner.test.", mdns.TypeA)
		reply, _, err := new(mdns.Client).ExchangeWithConn(msg, wire)
		if err != nil || reply.Rcode != want {
			t.Fatalf("DNS response %v, err %v, want %s", reply, err, mdns.RcodeToString[want])
		}
	}
	query(mdns.RcodeSuccess)
	content := config(`{"process_name":"worker","invert":true,"action":"predefined","rcode":"REFUSED"},`, "NXDOMAIN")
	_, request := runtimeClientPlan(t, f, content)
	op, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || op.Active.Revision != request.Expected.Revision+1 {
		t.Fatal(op, err)
	}
	query(mdns.RcodeNameError)
}

func TestRuntimeFirstProcessPublicPreparationKeepsOriginalStableOwner(t *testing.T) {
	if !runtimeCanPrepareProcessSearcher() {
		t.Skip("no independently owned desktop process searcher")
	}
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "provision.test"), nil)
	f.start(t)
	content := runtimeProvisionCandidate(t, map[string]stdjson.RawMessage{"find_process": []byte("true")})
	gateway := f.box.Router()
	if gateway == nil || gateway != f.box.runtime.gateway || gateway.NeedFindProcess() {
		t.Fatal("actual initial runtime gateway has unexpected process demand")
	}
	oldLease, old := f.acquire(t)
	defer oldLease.Release()
	if old.router != f.box.runtime.initialRouter || old.router.NeedFindProcess() {
		t.Fatal("initial leased graph was not the original stable process owner")
	}
	_, request := runtimeClientPlan(t, f, content)
	op, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || op.Active.Revision != request.Expected.Revision+1 {
		t.Fatal(op, err)
	}
	lease, err := f.box.runtime.store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if !lease.View().(*runtimeView).router.NeedFindProcess() || old.router.NeedFindProcess() ||
		f.box.runtime.initialRouter.NeedFindProcess() || f.box.Router() != gateway || !gateway.NeedFindProcess() {
		t.Fatal("private process owner was confused with initial stable graph")
	}
}

func TestRuntimeFirstNeighborDHCPPublicFailureIsBeforePublication(t *testing.T) {
	native := C.IsLinux && !C.IsAndroid || C.IsDarwin && !C.IsIos
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "provision.test"), nil)
	f.start(t)
	path := filepath.Join(t.TempDir(), "missing.leases")
	encodedPath, _ := stdjson.Marshal([]string{path})
	content := runtimeProvisionCandidate(t, map[string]stdjson.RawMessage{"find_neighbor": []byte("true"), "dhcp_lease_files": encodedPath})
	legacy, err := f.box.PlanRuntimeConfig(context.Background(), "actor-a", f.identity(), content)
	if err != nil || legacy.Applicable {
		t.Fatal("legacy native provision guard changed", legacy, err)
	}
	plan, err := f.box.PlanRuntimeConfigWithClientImpactPolicy(context.Background(), "actor-a", f.identity(), content, nil, RuntimeClientImpactPolicyExplicit)
	if err != nil || plan.Applicable != native {
		t.Fatal("native owner inventory mismatch", plan, err)
	}
	if !native {
		return
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Plan created the requested lease file", err)
	}
	request := RuntimeConfigApply{ContractVersion: 1, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest}
	operation, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || operation.Active != request.Expected || len(operation.Errors) == 0 {
		t.Fatal("unreadable first native resource published", operation, err)
	}
}

func TestRuntimeFirstNeighborDHCPPublicApplyCapturesRealLeaseSample(t *testing.T) {
	if !(C.IsLinux && !C.IsAndroid || C.IsDarwin && !C.IsIos) {
		t.Skip("no independent native neighbor reader")
	}
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "provision.test"), nil)
	f.start(t)
	path := filepath.Join(t.TempDir(), "dnsmasq.leases")
	initialLeases := "0 02:00:00:00:00:01 192.0.2.7 first-host *\n" +
		"0 02:00:00:00:00:02 2001:db8::7 v6-host *\n"
	if err := os.WriteFile(path, []byte(initialLeases), 0o600); err != nil {
		t.Fatal(err)
	}
	paths, _ := stdjson.Marshal([]string{path})
	content := runtimeProvisionCandidate(t, map[string]stdjson.RawMessage{"find_neighbor": []byte("true"), "dhcp_lease_files": paths})
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	var configuration map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(content, &configuration); err != nil {
		t.Fatal(err)
	}
	configuration["dns"] = []byte(fmt.Sprintf(`{
		"servers":[
			{"type":"udp","tag":"resolver","server":"127.0.0.1","server_port":%d},
			{"type":"local","tag":"dns-local","neighbor_domain":[".",".lan"]}
		],
		"rules":[{"domain_suffix":["lan","internal"],"domain_regex":["^[^.]+\\.?$"],
			"action":"predefined","rcode":"SERVFAIL","neighbor_server":"dns-local"}],
		"final":"resolver"
	}`, upstream.LocalAddr().(*net.UDPAddr).Port))
	content, err = stdjson.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	_, request := runtimeClientPlan(t, f, content)
	operation, err := f.box.ApplyRuntimeConfig(context.Background(), "actor-a", request)
	if err != nil || operation.Active.Revision != request.Expected.Revision+1 {
		t.Fatal("fresh native neighbor/lease prepare", operation, err)
	}
	resolver := f.box.Router().NeighborResolver()
	if resolver == nil || !f.box.Router().NeedFindNeighbor() {
		t.Fatal("published native resolver absent from stable gateway")
	}
	address := netip.MustParseAddr("192.0.2.7")
	if name, ok := resolver.LookupHostname(address); !ok || name != "first-host" {
		t.Fatal("initial DHCP sample absent", name, ok)
	}
	checkDNS := func(domain string, qtype uint16, rcode int, answer string) {
		t.Helper()
		lease, err := f.box.runtime.store.Acquire()
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release()
		query := new(mdns.Msg).SetQuestion(domain, qtype)
		reply, err := lease.View().(*runtimeView).DNSRouter().Exchange(runtimeTestContext(t), query, adapter.DNSQueryOptions{})
		if err != nil || reply == nil || reply.Rcode != rcode {
			t.Fatalf("%s type %d: response %v, error %v", domain, qtype, reply, err)
		}
		if answer == "" {
			if len(reply.Answer) != 0 {
				t.Fatalf("%s type %d: unexpected answers %v", domain, qtype, reply.Answer)
			}
		} else {
			if len(reply.Answer) != 1 {
				t.Fatalf("%s type %d: answers %v", domain, qtype, reply.Answer)
			}
			addresses := adapter.AppendDNSRecordAddresses(nil, reply.Answer[0])
			if reply.Answer[0].Header().Ttl != 0 || reply.Answer[0].Header().Rrtype != qtype ||
				len(addresses) != 1 || addresses[0].String() != answer {
				t.Fatalf("%s type %d: answers %v", domain, qtype, reply.Answer)
			}
		}
		t.Logf("%s type %d: %s %v", domain, qtype, mdns.RcodeToString[reply.Rcode], reply.Answer)
	}
	checkDNS("first-host.", mdns.TypeA, mdns.RcodeSuccess, "192.0.2.7")
	checkDNS("first-host.lan.", mdns.TypeA, mdns.RcodeSuccess, "192.0.2.7")
	checkDNS("first-host.lan.", mdns.TypeAAAA, mdns.RcodeServerFailure, "")
	checkDNS("v6-host.lan.", mdns.TypeAAAA, mdns.RcodeSuccess, "2001:db8::7")
	checkDNS("v6-host.lan.", mdns.TypeA, mdns.RcodeServerFailure, "")
	checkDNS("first-host.lan.", mdns.TypeTXT, mdns.RcodeServerFailure, "")
	checkDNS("first-host.internal.", mdns.TypeA, mdns.RcodeServerFailure, "")
	checkDNS("missing.", mdns.TypeA, mdns.RcodeServerFailure, "")
	if err := os.WriteFile(path, []byte("0 02:00:00:00:00:01 192.0.2.7 second-host *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lease, err := f.box.runtime.store.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	lease.View().(*runtimeView).platform.Refresh(context.Background())
	lease.Release()
	if name, ok := resolver.LookupHostname(address); !ok || name != "second-host" {
		t.Fatal("refresh used the old callback cache", name, ok)
	}
	checkDNS("first-host.", mdns.TypeA, mdns.RcodeServerFailure, "")
	checkDNS("second-host.lan.", mdns.TypeA, mdns.RcodeSuccess, "192.0.2.7")
	if err := upstream.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 512)
	if _, _, err := upstream.ReadFromUDP(packet); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("LAN guard sent a packet to the default upstream", err)
	}
	t.Logf("no packet reached the default UDP upstream after revision %d", operation.Active.Revision)
}

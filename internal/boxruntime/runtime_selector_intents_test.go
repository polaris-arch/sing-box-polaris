package boxruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	boxHTTP "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestSelectorIntentCandidateMembershipAndType(t *testing.T) {
	options := option.Options{Outbounds: []option.Outbound{{Type: C.TypeSelector, Tag: "default", Options: &option.SelectorOutboundOptions{Outbounds: []string{"a", "b"}}}}}
	intent := RuntimeSelectorIntent{Group: "default", Selected: "a", ExpectedSelectionPath: []string{"default", "auto", "a"}}
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent}); err != nil {
		t.Fatal(err)
	}
	intent.Selected = "removed"
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent}); err == nil {
		t.Fatal("removed member admitted")
	}
	intent.Selected = "a"
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent, intent}); err == nil {
		t.Fatal("duplicate group admitted")
	}
	options.Outbounds[0].Type = C.TypeURLTest
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent}); err == nil {
		t.Fatal("non-selector target admitted")
	}
}

func TestSelectorIntentSnapshotOwnsCallerPath(t *testing.T) {
	input := []RuntimeSelectorIntent{{Group: "rule", Selected: "winner", ExpectedSelectionPath: []string{"rule", "winner"}}}
	frozen := cloneRuntimeSelectorIntents(input)
	input[0].ExpectedSelectionPath[1] = "other"
	if frozen[0].ExpectedSelectionPath[1] != "winner" {
		t.Fatal("plan aliases mutable caller state")
	}
}

func TestSelectorPinMustMatchConfirmedPhysicalWinner(t *testing.T) {
	options := option.Options{Outbounds: []option.Outbound{
		{Type: C.TypeSelector, Tag: "rule", Options: &option.SelectorOutboundOptions{Outbounds: []string{"a", "auto"}}},
		{Type: C.TypeDirect, Tag: "a", Options: &option.DirectOutboundOptions{}},
		{Type: C.TypeURLTest, Tag: "auto", Options: &option.URLTestOutboundOptions{Outbounds: []string{"a"}}},
	}}
	intent := RuntimeSelectorIntent{Group: "rule", Selected: "auto", ExpectedSelectionPath: []string{"rule", "auto", "a"}, PinCurrentTCP: true}
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent}); err == nil {
		t.Fatal("automatic group accepted as frozen physical winner")
	}
	intent.Selected = "a"
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent}); err != nil {
		t.Fatal(err)
	}
	intent.ExpectedSelectionPath = nil
	if _, err := runtimeValidateSelectorIntents(options, []RuntimeSelectorIntent{intent}); err == nil {
		t.Fatal("new group claimed an observed winner")
	}
}

func TestRuntimeProbeSlotDisregardsImportedChoiceAndReplacementSnapshot(t *testing.T) {
	const slot = "probe-selector-0"
	const custom = "probe-selector-9"
	path := filepath.Join(t.TempDir(), "cache.db")
	openCache := func() (*cachefile.CacheFile, *adapter.Scope) {
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		cache := cachefile.New(t.Context(), logger, option.CacheFileOptions{Path: path, CacheID: "test"})
		if err := cache.Start(adapter.StartStateInitialize, scope); err != nil {
			_ = scope.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = scope.Close() })
		return cache, scope
	}
	cache, scope := openCache()
	for _, group := range []string{slot, custom, "proxy-selector"} {
		if err := cache.StoreSelected(group, "a"); err != nil {
			t.Fatal(err)
		}
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	config := func(port int) []byte {
		return []byte(fmt.Sprintf(`{
			"log":{"disabled":true},
			"experimental":{"cache_file":{"enabled":true,"cache_id":"test","path":%q}},
			"inbounds":[{"type":"http","tag":"probe-in-0","listen":"127.0.0.1"}],
			"dns":{"servers":[{"type":"udp","tag":"resolver","server":"192.0.2.53"},
				{"type":"https","tag":"dns-probe-exit-0","server":"223.5.5.5","server_port":443,"path":"/dns-query","detour":%q}],
				"rules":[{"inbound":["probe-in-0"],"query_type":["A","AAAA"],"action":"route","server":"dns-probe-exit-0","disable_cache":true}],"final":"resolver"},
			"outbounds":[{"type":"direct","tag":"direct"},
				{"type":"socks","tag":"a","server":"192.0.2.1","server_port":%d},
				{"type":"socks","tag":"b","server":"192.0.2.2","server_port":1080},
				{"type":"selector","tag":%q,"outbounds":["a","b","direct"],"default":"direct","interrupt_exist_connections":true},
				{"type":"selector","tag":%q,"outbounds":["a","b","direct"],"default":"direct","interrupt_exist_connections":true},
				{"type":"selector","tag":"proxy-selector","outbounds":["a","b","direct"],"default":"direct"}],
			"route":{"rules":[{"inbound":["probe-in-0"],"action":"route","outbound":%q}],"final":"proxy-selector"}
		}`, path, slot, port, slot, custom, slot))
	}
	start := func(legacy bool) *runtimeTestFixture {
		f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.org"), nil)
		boxHTTP.RegisterInbound(service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry))
		transport.RegisterHTTPS(service.FromContext[adapter.DNSTransportRegistry](f.ctx).(*dns.TransportRegistry))
		options.Options = option.Options{}
		if err := json.UnmarshalContext(f.ctx, config(1080), &options.Options); err != nil {
			t.Fatal(err)
		}
		if legacy {
			options.Certificate = &option.CertificateOptions{Store: C.CertificateStoreNone, CertificateDirectoryPath: []string{t.TempDir()}}
		}
		box, err := New(options)
		if err != nil {
			t.Fatal(err)
		}
		f.box = box
		t.Cleanup(func() { _ = box.CloseWithResult() })
		if (box.runtime == nil) != legacy {
			t.Fatal("fixture reached unexpected Box construction path")
		}
		f.start(t)
		return f
	}
	check := func(f *runtimeTestFixture, group, want string) {
		t.Helper()
		outbound, exists := f.box.Outbound().Outbound(group)
		if !exists {
			t.Fatalf("missing group %s", group)
		}
		if got := outbound.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag(); got != want {
			t.Errorf("%s selected %s; want %s", group, got, want)
		}
	}
	choose := func(f *runtimeTestFixture, group, member string) {
		t.Helper()
		outbound, exists := f.box.Outbound().Outbound(group)
		if !exists || !outbound.(interface{ SelectOutbound(string) bool }).SelectOutbound(member) {
			t.Fatalf("legacy-compatible selector mutation rejected %s → %s", group, member)
		}
		check(f, group, member)
	}

	f := start(false)
	apply := func(content []byte, revision uint64) {
		t.Helper()
		_, request := f.plan(t, content)
		operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", request)
		if err != nil || operation.Active.Revision != revision {
			t.Fatalf("failed real graph replacement: revision=%d, err=%v", operation.Active.Revision, err)
		}
	}
	check(f, slot, "direct")
	check(f, custom, "direct")
	check(f, "proxy-selector", "direct")
	choose(f, slot, "b")
	choose(f, custom, "b")
	choose(f, "proxy-selector", "b")
	apply(config(1081), 2)
	check(f, slot, "direct")
	check(f, custom, "b")
	check(f, "proxy-selector", "b")
	choose(f, slot, "b")

	// A route-only update after bootstrap reuses this exact selector, listener,
	// DNS transport and member. Only a winning publication may clear its pin.
	func() {
		previousLease, err := f.box.runtime.store.Acquire()
		if err != nil {
			t.Fatal(err)
		}
		defer previousLease.Release()
		previous := previousLease.View().(*runtimeView)
		slotOutbound, _ := previous.OutboundManager().Outbound(slot)
		probe := slotOutbound.(*group.Selector)
		dialCtx, selected, proofCurrent := probe.ScopePoolProbeSelection(t.Context(), previous.Identity().Revision)
		if selected == nil || selected.Tag() != "b" || !proofCurrent() {
			t.Fatal("old graph did not capture the selected member")
		}
		actualB := selected.(*runtimeTestSocks)
		remote, peer := net.Pipe()
		defer remote.Close()
		defer peer.Close()
		actualB.dialHook = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return remote, nil }
		business, _ := previous.OutboundManager().Outbound("proxy-selector")
		conn, err := business.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		next := bytes.Replace(config(1081), []byte(`"outbound":"probe-selector-0"}],"final":"proxy-selector"`), []byte(`"outbound":"probe-selector-0"},{"domain":"unrelated.example","action":"route","outbound":"proxy-selector"}],"final":"proxy-selector"`), 1)

		failed := bytes.Replace(next, []byte(`"outbounds":[`), []byte(`"outbounds":[{"type":"socks","tag":"reject-stage","server":"192.0.2.3","server_port":1080},`), 1)
		f.setConstructorHook(func(outbound *runtimeTestSocks) error {
			if outbound.Tag() == "reject-stage" {
				outbound.startHook = func(stage adapter.StartStage) error {
					if stage == adapter.StartStatePostStart {
						return errors.New("rejected before publishing probe reset")
					}
					return nil
				}
			}
			return nil
		})
		_, request := f.plan(t, failed)
		rejected, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", request)
		f.setConstructorHook(nil)
		if err != nil || len(rejected.Errors) == 0 || rejected.Active.Revision != previous.Identity().Revision || !proofCurrent() {
			t.Fatalf("failed publication changed the active probe: revision=%d, errors=%v, err=%v", rejected.Active.Revision, rejected.Errors, err)
		}
		check(f, slot, "b")
		apply(next, 3)
		activeLease, err := f.box.runtime.store.Acquire()
		if err != nil {
			t.Fatal(err)
		}
		defer activeLease.Release()
		active := activeLease.View().(*runtimeView)
		reused, _ := active.OutboundManager().Outbound(slot)
		if reused != slotOutbound || active.componentIDs["outbound:"+slot] != previous.componentIDs["outbound:"+slot] ||
			active.componentIDs["inbound:probe-in-0"] != previous.componentIDs["inbound:probe-in-0"] ||
			active.componentIDs["dns-transport:dns-probe-exit-0"] != previous.componentIDs["dns-transport:dns-probe-exit-0"] {
			t.Fatal("route-only publication rebuilt an unchanged probe resource")
		}
		check(f, slot, "direct")
		if outbounds, servers := probe.References(); len(outbounds) != 1 || outbounds[0] != "direct" || len(servers) != 0 {
			t.Fatalf("retired probe member still contributes census references: outbounds=%v servers=%v", outbounds, servers)
		}
		if proofCurrent() {
			t.Fatal("old in-flight probe could prove a reset selection")
		}
		if _, err := probe.DialContext(dialCtx, N.NetworkTCP, M.Socksaddr{}); !errors.Is(err, urltest.ErrProbeNotRun) {
			t.Fatalf("old in-flight DNS detour borrowed the reset member: %v", err)
		}

		manager := f.box.Outbound().(*runtimeOutboundManager)
		if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), active.Identity(), slot, "b"); !accepted || err != nil {
			t.Fatalf("fresh graph could not reselect the same slot member: %v", err)
		}
		if accepted, err := manager.SelectOutboundAtGraphContext(t.Context(), previous.Identity(), slot, "direct"); accepted || !errors.Is(err, adapter.ErrProbeGraphChanged) {
			t.Fatalf("old graph release reached the new selection: accepted=%v error=%v", accepted, err)
		}
		if _, selected, _ := probe.ScopePoolProbeSelection(t.Context(), previous.Identity().Revision); selected != nil || proofCurrent() {
			t.Fatal("old graph borrowed the new selection of its previous member")
		}
		check(f, slot, "b")
		deadline, _ := runtimeTestContext(t).Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		payload := []byte("admitted business")
		sent := make(chan error, 1)
		go func() {
			_, writeErr := peer.Write(payload)
			sent <- writeErr
		}()
		reader := make([]byte, len(payload))
		if _, err := conn.Read(reader); err != nil || !bytes.Equal(reader, payload) {
			t.Fatalf("admitted business flow interrupted, got=%q err=%v", reader, err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}()

	var typed option.Options
	if err := json.UnmarshalContext(f.ctx, config(1081), &typed); err != nil {
		t.Fatal(err)
	}
	if _, err := runtimeValidateSelectorIntents(typed, []RuntimeSelectorIntent{{Group: slot, Selected: "b"}}); err == nil {
		t.Fatal("durable intent accepted for an ephemeral pool slot")
	}
	if _, err := runtimeValidateSelectorIntents(typed, []RuntimeSelectorIntent{{Group: custom, Selected: "b"}}); err != nil {
		t.Fatal("durable intent rejected for ordinary selector with reserve-like tag", err)
	}
	t.Run("rule_download_owns_the_selector_after_freezing", func(t *testing.T) {
		remote := typed
		route := *typed.Route
		remote.Route = &route
		route.RuleSet = runtimeRemoteTestOptions().Route.RuleSet
		route.RuleSet[0].RemoteOptions.HTTPClient = &option.HTTPClientOptions{DialerOptions: option.DialerOptions{Detour: slot}}
		intent := []RuntimeSelectorIntent{{Group: slot, Selected: "b", ExpectedSelectionPath: []string{slot, "a"}}}
		if _, err := runtimeValidateSelectorIntents(remote, intent); err != nil {
			t.Fatal(err)
		}
		digest := runtimeRemoteTestDigest(t, remote)
		transport := runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(runtimeTestSourceBytes("example.org")))}, nil
		})
		batch, err := runtimePrepareRemoteSources(t.Context(), remote, digest, runtimeRemoteTestSession(digest, transport, func() error { return nil }))
		if err != nil {
			t.Fatal(err)
		}
		frozen, _, _, problems := runtimeSnapshotSources(t.Context(), f.ctx, remote, batch)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		if !runtimeSelectorSwitchInterrupts(intent, frozen.Outbounds, f.box.runtime.resources)[slot] {
			t.Fatal("inlining a rule set lost the selector's connection policy")
		}
	})
	t.Run("ordinary_consumers", func(t *testing.T) {
		isEphemeral := func(o option.Options) bool {
			index := slices.IndexFunc(o.Outbounds, func(outbound option.Outbound) bool { return outbound.Tag == slot })
			return o.Outbounds[index].Options.(*option.SelectorOutboundOptions).EphemeralPoolProbe
		}
		for _, test := range []struct {
			name    string
			consume func(*option.Options)
		}{
			{"ordinary selector member", func(o *option.Options) {
				group := o.Outbounds[len(o.Outbounds)-1].Options.(*option.SelectorOutboundOptions)
				group.Outbounds = append(group.Outbounds, slot)
			}},
			{"URL-test member", func(o *option.Options) {
				o.Outbounds = append(o.Outbounds, option.Outbound{Type: C.TypeURLTest, Tag: "custom-test", Options: &option.URLTestOutboundOptions{Outbounds: []string{slot}}})
			}},
			{"custom outbound detour", func(o *option.Options) {
				o.Outbounds[1].Options.(*option.SOCKSOutboundOptions).Detour = slot
			}},
			{"additional DNS route", func(o *option.Options) {
				rule := o.DNS.Rules[0]
				rule.DefaultOptions.Inbound = []string{"other-in"}
				o.DNS.Rules = append(o.DNS.Rules, rule)
			}},
			{"custom resolver", func(o *option.Options) {
				o.Route.DefaultDomainResolver = &option.DomainResolveOptions{Server: "dns-probe-exit-0"}
			}},
			{"remote rule-set download detour", func(o *option.Options) {
				o.Route.RuleSet = []option.RuleSet{{Type: C.RuleSetTypeRemote, RemoteOptions: option.RemoteRuleSet{DownloadDetour: slot}}}
			}},
			{"remote rule-set HTTP client", func(o *option.Options) {
				o.Route.RuleSet = []option.RuleSet{{Type: C.RuleSetTypeRemote, RemoteOptions: option.RemoteRuleSet{HTTPClient: &option.HTTPClientOptions{
					DialerOptions: option.DialerOptions{Detour: slot},
				}}}}
			}},
			{"certificate provider HTTP client", func(o *option.Options) {
				o.CertificateProviders = []option.CertificateProvider{{Options: &option.ACMECertificateProviderOptions{HTTPClient: &option.HTTPClientOptions{
					DialerOptions: option.DialerOptions{Detour: slot},
				}}}}
			}},
			{"implicit default outbound", func(o *option.Options) {
				o.Route.Final = ""
				o.Outbounds[0], o.Outbounds[3] = o.Outbounds[3], o.Outbounds[0]
			}},
			{"implicit default DNS", func(o *option.Options) {
				o.DNS.Final = ""
				o.DNS.Servers[0], o.DNS.Servers[1] = o.DNS.Servers[1], o.DNS.Servers[0]
			}},
			{"DNS wildcard", func(o *option.Options) {
				o.DNS.Rules[0].DefaultOptions.QueryType = nil
			}},
		} {
			t.Run(test.name, func(t *testing.T) {
				var ordinary option.Options
				if err := json.UnmarshalContext(f.ctx, config(1081), &ordinary); err != nil {
					t.Fatal(err)
				}
				configured := withAppProbeSelectionScope(ordinary)
				if isEphemeral(ordinary) || !isEphemeral(configured) {
					t.Fatal("selector ownership mutated shared configuration or missed the App slot")
				}
				test.consume(&configured)
				if replacement := withAppProbeSelectionScope(configured); isEphemeral(replacement) || !isEphemeral(configured) {
					t.Fatal("ordinary consumer retained an ephemeral slot or changed the borrowed owner")
				}
			})
		}
	})

	// Changing only the route role must replace the slot, even though its own
	// options and all resolved member outbounds are exactly the same.
	ordinary := bytes.Replace(config(1081), []byte(`"action":"route","outbound"`), []byte(`"action":"route","network":"tcp","outbound"`), 1)
	apply(ordinary, 4)
	check(f, slot, "a")
	choose(f, slot, "b")
	apply(config(1081), 5)
	check(f, slot, "direct")
	choose(f, slot, "b")
	choose(f, slot, "direct")
	if err := f.box.CloseWithResult(); err != nil {
		t.Fatal(err)
	}

	cache, scope = openCache()
	if err := cache.StoreSelected(slot, "a"); err != nil {
		t.Fatal(err)
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	legacy := start(true)
	check(legacy, slot, "direct")
	check(legacy, custom, "b")
	choose(legacy, slot, "b")
	if err := legacy.box.CloseWithResult(); err != nil {
		t.Fatal(err)
	}
	cache, _ = openCache()
	if got := cache.LoadSelected(slot); got != "a" {
		t.Errorf("probe slot rewrote the previously imported cache row: %q", got)
	}
	if got := cache.LoadSelected(custom); got != "b" {
		t.Fatalf("custom selector's persisted choice = %q", got)
	}
}

func TestRuntimeColdStartJudgesSelectorDefaultOverCache(t *testing.T) {
	for _, test := range []struct {
		name, cached, defaultTag string
		fails                    bool
	}{
		{"cached failed node, good default", "b", "a", false},
		{"cached good node, failed default", "a", "b", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cache.db")
			logger := log.NewNOPFactory().Logger()
			scope := adapter.NewScope(t.Context(), logger)
			cache := cachefile.New(t.Context(), logger, option.CacheFileOptions{Path: path, CacheID: "test"})
			if err := cache.Start(adapter.StartStateInitialize, scope); err != nil {
				_ = scope.Close()
				t.Fatal(err)
			}
			if err := cache.StoreSelected("select", test.cached); err != nil {
				_ = scope.Close()
				t.Fatal(err)
			}
			if err := scope.Close(); err != nil {
				t.Fatal(err)
			}
			content := bytes.Replace(runtimeTestConfig(1080, "example.org"), []byte(`"default":"a"`), []byte(`"default":"`+test.defaultTag+`"`), 1)
			content = bytes.Replace(content, []byte(`"log":`), []byte(fmt.Sprintf(`"experimental":{"cache_file":{"enabled":true,"cache_id":"test","path":%q}},"log":`, path)), 1)
			f := newRuntimeTestFixture(t, content, func(outbound *runtimeTestSocks) error {
				if outbound.Tag() == "b" {
					outbound.startHook = func(stage adapter.StartStage) error {
						if stage == adapter.StartStateStart {
							return errors.New("injected selected start failure")
						}
						return nil
					}
				}
				return nil
			})
			err := f.box.Start()
			if test.fails != (err != nil) || err != nil && !strings.Contains(err.Error(), "outbound/socks[b]") {
				t.Fatalf("cold start: %v", err)
			}
			if !test.fails {
				selector, _ := f.box.Outbound().Outbound("select")
				if got := selector.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag(); got != test.defaultTag {
					t.Fatalf("select selected %s; want %s", got, test.defaultTag)
				}
			}
		})
	}
}

func TestRuntimeSelectorIntentInterruptsRetiredFlowsOnChangedSelection(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		interrupt  bool
		nested     bool
		selected   string
		closed     bool
		configOnly bool
		mixed      bool
	}{
		{"switch on, changed", true, false, "b", true, false, false},
		{"switch off, changed", false, false, "b", false, false, false},
		{"switch on, unchanged", true, false, "a", false, false, false},
		{"nested switch off, parent on", false, true, "b", false, false, false},
		{"nested switch on, parent off", true, true, "b", true, false, false},
		{"config removes selected member, switch on", true, false, "b", true, true, false},
		{"config removes selected member, switch off", false, false, "b", false, true, false},
		{"config removes unselected member", true, false, "a", false, true, false},
		{"config removes selected child member, child on", true, true, "b", true, true, false},
		{"config removes selected child member, child off", false, true, "b", false, true, false},
		{"config removes unselected member with independent intent", true, false, "a", false, true, true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			content := runtimeTestConfig(1080, "example.com")
			defaultSelector := []byte(`{"type":"selector","tag":"select","outbounds":["a","b"],"default":"a"}`)
			selector := fmt.Sprintf(`{"type":"selector","tag":"select","outbounds":["a","b"],"default":"a","interrupt_exist_connections":%t}`, testCase.interrupt)
			intentGroup := "select"
			if testCase.nested {
				intentGroup = "inner"
				selector = fmt.Sprintf(`{"type":"selector","tag":"inner","outbounds":["a","b"],"default":"a","interrupt_exist_connections":%t},{"type":"selector","tag":"select","outbounds":["inner"],"interrupt_exist_connections":%t}`, testCase.interrupt, !testCase.interrupt)
			}
			if testCase.configOnly {
				selector += `,{"type":"selector","tag":"unaffected","outbounds":["a","b"],"default":"a","interrupt_exist_connections":true}`
			}
			if testCase.mixed {
				selector += `,{"type":"selector","tag":"independent","outbounds":["a","b"],"default":"a"}`
			}
			content = bytes.Replace(content, defaultSelector, []byte(selector), 1)
			f := newRuntimeTestFixture(t, content, nil)
			f.start(t)
			runtimeTestPublishBootstrapPlatformClosure(t, f)
			lease, view := f.acquire(t)
			previous, _ := view.OutboundManager().Outbound("select")
			leaf := runtimeTestResource(t, f, view.componentIDs["outbound:a"])
			dnsResource := runtimeTestResource(t, f, view.componentIDs["dns-transport:resolver"])
			lease.Release()
			remote, internalPeer := net.Pipe()
			defer internalPeer.Close()
			oldLeaf, _ := view.OutboundManager().Outbound("a")
			oldLeaf.(*runtimeTestSocks).dialHook = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return remote, nil }
			internal, err := previous.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
			if err != nil {
				t.Fatal(err)
			}
			defer internal.Close()
			verdict := adapter.JudgeFlow(f.box.Router(), adapter.InboundContext{}, uint8(header.TCPProtocolNumber),
				netip.MustParseAddrPort("192.0.2.10:1234"), netip.MustParseAddrPort("198.51.100.2:80"), nil)
			defer verdict.Release()
			if verdict.Action != tun.ActionAccept {
				t.Fatalf("expected TUN route handoff, got %v", verdict.Action)
			}
			delivery, err := verdict.CloneForDelivery()
			if err != nil {
				t.Fatal(err)
			}
			defer delivery.Release()
			peer, upstream, externalClosed := f.routeTCPPipe(t, delivery.BindContext(t.Context()), oldLeaf.(*runtimeTestSocks))
			delivery.Release()
			if !testCase.nested {
				content = bytes.Replace(content, []byte("192.0.2.53"), []byte("192.0.2.54"), 1)
				content = bytes.Replace(content, []byte(`"tag":"a","server":"192.0.2.1","server_port":1080`), []byte(`"tag":"a","server":"192.0.2.1","server_port":1081`), 1)
			}
			var intents []RuntimeSelectorIntent
			if testCase.configOnly {
				remaining := fmt.Sprintf(`"outbounds":[%q],"default":%q`, testCase.selected, testCase.selected)
				content = bytes.Replace(content, []byte(`"outbounds":["a","b"],"default":"a"`), []byte(remaining), 1)
			} else {
				intents = []RuntimeSelectorIntent{{Group: intentGroup, Selected: testCase.selected, ExpectedSelectionPath: []string{intentGroup, "a"}}}
			}
			if testCase.mixed {
				intents = append(intents, RuntimeSelectorIntent{Group: "independent", Selected: "b", ExpectedSelectionPath: []string{"independent", "a"}})
			}
			plan, err := f.box.planRuntimeConfigWithClientImpactPolicy(t.Context(), "actor-a", f.identity(), content, RuntimeClientImpactPolicyExplicit, intents...)
			if err != nil || !plan.Applicable {
				t.Fatalf("plan rejected: %+v, %v", plan, err)
			}
			if plan.ImpactConfirmationRequired {
				t.Fatal("selection change unexpectedly requires separate confirmation")
			}
			var classes []string
			for _, impact := range plan.Impacts {
				if impact.Path == "outbounds.select" {
					classes = impact.AffectedSessionClasses
				}
				if testCase.configOnly && impact.Path == "outbounds.unaffected" {
					t.Errorf("unchanged selection reported an impact: %+v", impact)
				}
			}
			var wantClasses []string
			if testCase.selected != "a" {
				wantClasses = []string{"internal TCP connections on a changed leaf", "internal UDP associations on a changed leaf"}
			}
			if testCase.closed {
				wantClasses = append(wantClasses, "inbound TCP connections on a changed leaf", "inbound UDP associations on a changed leaf")
			}
			if !slices.Equal(classes, wantClasses) {
				t.Errorf("selection impact session classes = %v; want %v", classes, wantClasses)
			}
			operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
			if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
				t.Fatalf("candidate not published: %+v, %v", operation, err)
			}
			if testCase.configOnly {
				active, activeView := f.acquire(t)
				current, _ := activeView.OutboundManager().Outbound("select")
				selected := group.RealTag(current, N.NetworkTCP)
				active.Release()
				if selected != testCase.selected {
					t.Fatalf("config selection = %q; want %q", selected, testCase.selected)
				}
			}
			if !testCase.nested {
				if err = dnsResource.owner.WaitClosed(runtimeTestContext(t)); err != nil {
					t.Fatalf("retired DNS transport was retained by a TUN verdict: %v", err)
				}
			}
			if testCase.closed {
				runtimeTestWait(t, externalClosed, "retired external flow interruption")
			} else {
				select {
				case <-leaf.owner.Closed():
					t.Fatal("retired live flow lost its selected leaf")
				default:
				}
				deadline, _ := runtimeTestContext(t).Deadline()
				_ = peer.SetDeadline(deadline)
				_ = upstream.SetDeadline(deadline)
				sent := make(chan error, 1)
				go func() { _, err := peer.Write([]byte("x")); sent <- err }()
				var payload [1]byte
				if _, err = io.ReadFull(upstream, payload[:]); err != nil || payload[0] != 'x' {
					t.Fatalf("old flow could not forward after publication: %q, %v", payload, err)
				}
				if err = <-sent; err != nil {
					t.Fatal(err)
				}
				active, activeView := f.acquire(t)
				current, _ := activeView.OutboundManager().Outbound(testCase.selected)
				active.Release()
				f.routeTCPPipe(t, verdict.BindContext(t.Context()), current.(*runtimeTestSocks))
				_ = peer.Close()
				_ = upstream.Close()
				runtimeTestWait(t, externalClosed, "old flow completion")
			}
			if closed := remote.SetDeadline(time.Time{}) != nil; closed != (testCase.selected != "a") {
				t.Fatalf("retired internal flow closed=%t; want %t", closed, testCase.selected != "a")
			}
			verdict.Release()
			if !testCase.nested {
				if err = leaf.owner.WaitClosed(runtimeTestContext(t)); err != nil {
					t.Fatalf("retired leaf did not drain after the flow and verdict released: %v", err)
				}
			}
		})
	}
}

func TestRuntimeSelectorPinReportsUDPOnlyWhenTCPLeafIsUnchanged(t *testing.T) {
	f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.com"), func(o *runtimeTestSocks) error {
		o.dialHook = func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return nil
	})
	group.RegisterURLTest(service.FromContext[adapter.OutboundRegistry](f.ctx).(*outbound.Registry))
	options.Outbounds[0].Options.(*option.SOCKSOutboundOptions).Network = N.NetworkTCP
	options.Outbounds[1].Options.(*option.SOCKSOutboundOptions).Network = N.NetworkUDP
	options.Outbounds[2].Options = &option.SelectorOutboundOptions{
		Outbounds: []string{"a", "auto"}, Default: "auto", InterruptExistConnections: true,
	}
	options.Outbounds = append(options.Outbounds, option.Outbound{Tag: "auto", Type: C.TypeURLTest, Options: &option.URLTestOutboundOptions{
		Outbounds: []string{"a", "b"}, URL: "http://127.0.0.1:1",
	}})
	content := runtimeResourceEncode(t, f, options.Options)
	runtimeResourceNew(t, f, options)
	f.start(t)
	runtimeTestPublishBootstrapPlatformClosure(t, f)
	lease, view := f.acquire(t)
	defer lease.Release()
	auto, _ := view.outbounds.Outbound("auto")
	outboundBefore, _ := view.outbounds.Outbound("select")
	selector := outboundBefore.(*group.Selector)
	intent := RuntimeSelectorIntent{Group: "select", Selected: "a", ExpectedSelectionPath: []string{"select", "auto", "a"}, PinCurrentTCP: true}
	plan, err := f.box.planRuntimeConfigWithClientImpactPolicy(t.Context(), "actor-a", f.identity(), content, RuntimeClientImpactPolicyExplicit, intent)
	if err != nil || plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "STALE_SELECTION" {
		t.Fatalf("unmeasured URLTest fallback accepted as a confirmed winner: %+v, %v", plan, err)
	}
	intent.PinCurrentTCP = false
	plan, err = f.box.planRuntimeConfigWithClientImpactPolicy(t.Context(), "actor-a", f.identity(), content, RuntimeClientImpactPolicyExplicit, intent)
	if err != nil || !plan.Applicable {
		t.Errorf("the actual URLTest fallback could not be used by a regular intent: %+v, %v", plan, err)
	}
	history, _, _ := view.RuntimeURLTestHistory("auto")
	history.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 10})
	history.StoreURLTestHistory("b", &adapter.URLTestHistory{Delay: 10})
	auto.(*group.URLTest).PerformUpdateCheck()
	tcpLeaf, _ := view.outbounds.Outbound("a")
	udpLeaf, _ := view.outbounds.Outbound("b")
	if auto.(*group.URLTest).Selected(N.NetworkTCP) != tcpLeaf || auto.(*group.URLTest).Selected(N.NetworkUDP) != udpLeaf {
		t.Fatal("expected different current TCP and UDP leaves")
	}
	for network, leaf := range map[string]adapter.Outbound{N.NetworkTCP: tcpLeaf, N.NetworkUDP: udpLeaf} {
		registered, peer := net.Pipe()
		defer peer.Close()
		defer registered.Close()
		detach, ok := selector.AttachNetworkConnectionForSelection(network, registered, auto, leaf)
		if !ok {
			t.Fatalf("could not register %s flow", network)
		}
		defer detach()
		defer func() {
			if closed := errors.Is(registered.SetDeadline(time.Time{}), io.ErrClosedPipe); closed != (network == N.NetworkUDP) {
				t.Errorf("retired %s flow closed = %t", network, closed)
			}
		}()
	}
	intent.PinCurrentTCP = true
	plan, err = f.box.planRuntimeConfigWithClientImpactPolicy(t.Context(), "actor-a", f.identity(), content, RuntimeClientImpactPolicyExplicit, intent)
	if err != nil || !plan.Applicable || plan.ImpactConfirmationRequired {
		t.Fatalf("unexpected pin plan: %+v, %v", plan, err)
	}
	var classes []string
	for _, impact := range plan.Impacts {
		if impact.Path == "outbounds.select" {
			classes = impact.AffectedSessionClasses
		}
	}
	want := []string{"internal UDP associations on a changed leaf", "inbound UDP associations on a changed leaf"}
	if !slices.Equal(classes, want) {
		t.Errorf("pin impact session classes = %v; want %v", classes, want)
	}
	operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
	if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
		t.Fatalf("pin not published: %+v, %v", operation, err)
	}
}

func TestRuntimeSelectionInterruptsRetiredSelectorFlows(t *testing.T) {
	for _, test := range []struct {
		interrupt, nested bool
	}{{true, false}, {false, false}, {true, true}, {false, true}} {
		interrupt := test.interrupt
		t.Run(fmt.Sprintf("interrupt=%t/nested=%t", interrupt, test.nested), func(t *testing.T) {
			content := runtimeTestConfig(1080, "example.com")
			content = bytes.Replace(content, []byte(`"default":"a"}`), []byte(fmt.Sprintf(`"default":"a","interrupt_exist_connections":%t}`, interrupt)), 1)
			f := newRuntimeTestFixture(t, content, nil)
			f.start(t)
			runtimeTestPublishBootstrapPlatformClosure(t, f)
			lease, view := f.acquire(t)
			previous, _ := view.OutboundManager().Outbound("select")
			oldLeaf, _ := view.OutboundManager().Outbound("a")
			lease.Release()
			remote, internalPeer := net.Pipe()
			defer internalPeer.Close()
			oldLeaf.(*runtimeTestSocks).dialHook = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return remote, nil }
			internal, err := previous.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
			if err != nil {
				t.Fatal(err)
			}
			defer internal.Close()
			peer, upstream, externalClosed := f.routeTCPPipe(t, t.Context(), oldLeaf.(*runtimeTestSocks))
			content = bytes.Replace(content, []byte(`"tag":"a","server":"192.0.2.1","server_port":1080`), []byte(`"tag":"a","server":"192.0.2.1","server_port":1081`), 1)
			target := "select"
			if test.nested {
				// The retired flow still uses a. The replacement now reaches a
				// through a child selector with its own interruption policy.
				target = "inner"
				prefix := fmt.Sprintf(`{"type":"selector","tag":"select","outbounds":["inner"],"interrupt_exist_connections":%t},{"type":"selector","tag":"inner",`, !interrupt)
				content = bytes.Replace(content, []byte(`{"type":"selector","tag":"select",`), []byte(prefix), 1)
			}
			plan, err := f.box.planRuntimeConfig(t.Context(), "actor-a", f.identity(), content)
			if err != nil || !plan.Applicable {
				t.Fatalf("plan rejected: %+v, %v", plan, err)
			}
			operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
			if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
				t.Fatalf("candidate not published: %+v, %v", operation, err)
			}
			active, activeView := f.acquire(t)
			current, _ := activeView.OutboundManager().Outbound("select")
			id := activeView.componentIDs["outbound:"+target]
			active.Release()
			if current == previous {
				t.Fatal("selector was not replaced")
			}
			if err := remote.SetDeadline(time.Time{}); err != nil {
				t.Fatal("same destination interrupted the retired connection", err)
			}
			if !f.box.runtime.SelectRuntimeOutbound(id, target, "b") {
				t.Fatal("selection rejected")
			}
			if remote.SetDeadline(time.Time{}) == nil {
				t.Fatal("retired internal flow still open after switching the active path")
			}
			deadline, _ := runtimeTestContext(t).Deadline()
			_ = internalPeer.SetDeadline(deadline)
			if _, err = internalPeer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("retired internal flow survived the selection change: %v", err)
			}
			if interrupt {
				runtimeTestWait(t, externalClosed, "retired external flow interruption")
				return
			}
			_ = peer.SetDeadline(deadline)
			_ = upstream.SetDeadline(deadline)
			sent := make(chan error, 1)
			go func() { _, err := peer.Write([]byte("x")); sent <- err }()
			var payload [1]byte
			if _, err = io.ReadFull(upstream, payload[:]); err != nil || payload[0] != 'x' {
				t.Fatalf("retired external flow was interrupted with the switch off: %q, %v", payload, err)
			}
			if err = <-sent; err != nil {
				t.Fatal(err)
			}
			_ = peer.Close()
			_ = upstream.Close()
			runtimeTestWait(t, externalClosed, "old flow completion")
		})
	}
}

func TestRuntimeSelectorRetirementImpactsFollowChangedOwners(t *testing.T) {
	for _, tc := range []struct {
		name, beforeType, afterType string
		rebuildURLTest              bool
		wantLeaf                    string
	}{
		{"reused URLTest", C.TypeURLTest, C.TypeURLTest, false, "b"},
		{"replaced URLTest", C.TypeURLTest, C.TypeURLTest, true, "a"},
		{"leaf becomes selector", C.TypeSOCKS, C.TypeSelector, false, "b"},
		{"selector becomes leaf", C.TypeSelector, C.TypeSOCKS, false, "member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.com"), func(o *runtimeTestSocks) error {
				o.dialHook = func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil
			})
			group.RegisterURLTest(service.FromContext[adapter.OutboundRegistry](f.ctx).(*outbound.Registry))
			memberOptions := func(outboundType string, tolerance uint16) option.Outbound {
				member := option.Outbound{Tag: "member", Type: outboundType}
				switch outboundType {
				case C.TypeURLTest:
					member.Options = &option.URLTestOutboundOptions{
						Outbounds: []string{"a", "b"}, URL: "http://127.0.0.1:1",
						Tolerance: tolerance, InterruptExistConnections: true,
					}
				case C.TypeSelector:
					member.Options = &option.SelectorOutboundOptions{Outbounds: []string{"b"}}
				default:
					member.Options = options.Outbounds[0].Options
				}
				return member
			}
			options.Outbounds[2].Options = &option.SelectorOutboundOptions{Outbounds: []string{"member"}, InterruptExistConnections: true}
			options.Outbounds = append(options.Outbounds, memberOptions(tc.beforeType, 0))
			runtimeResourceNew(t, f, options)
			f.start(t)
			runtimeTestPublishBootstrapPlatformClosure(t, f)
			lease, view := f.acquire(t)
			previous, _ := view.outbounds.Outbound("select")
			member, _ := view.outbounds.Outbound("member")
			if auto, ok := member.(*group.URLTest); ok {
				history, _, _ := view.RuntimeURLTestHistory("member")
				history.StoreURLTestHistory("b", &adapter.URLTestHistory{Delay: 10})
				auto.PerformUpdateCheck()
			}
			networks := []string{N.NetworkTCP, N.NetworkUDP}
			registered := make(map[string]net.Conn)
			for _, network := range networks {
				leaf, _ := view.outbounds.Outbound(group.RealTag(previous, network))
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()
				detach, attached := previous.(*group.Selector).AttachNetworkConnectionForSelection(network, conn, member, leaf)
				if !attached {
					t.Fatalf("failed to attach old %s connection", network)
				}
				defer detach()
				registered[network] = conn
			}
			willSwitch := group.RealTag(previous, N.NetworkTCP) != tc.wantLeaf
			lease.Release()

			candidate := options.Options
			candidate.Outbounds = slices.Clone(candidate.Outbounds)
			candidate.Outbounds[2].Options = &option.SelectorOutboundOptions{Outbounds: []string{"member", "a"}, InterruptExistConnections: true}
			if tc.rebuildURLTest {
				candidate.Outbounds[3] = memberOptions(tc.afterType, 65)
			} else if tc.afterType != tc.beforeType {
				candidate.Outbounds[3] = memberOptions(tc.afterType, 0)
			}
			content := runtimeResourceEncode(t, f, candidate)
			plan, err := f.box.planRuntimeConfig(t.Context(), "actor-a", f.identity(), content)
			if err != nil || !plan.Applicable {
				t.Fatalf("plan rejected: %+v, %v", plan, err)
			}
			warnings := make(map[string][]string)
			for _, impact := range plan.Impacts {
				warnings[impact.Path] = impact.AffectedSessionClasses
			}
			var wantClasses []string
			if willSwitch {
				wantClasses = []string{"internal TCP connections on a changed leaf", "internal UDP associations on a changed leaf", "inbound TCP connections on a changed leaf", "inbound UDP associations on a changed leaf"}
			}
			if classes := warnings["outbounds.select"]; !slices.Equal(classes, wantClasses) {
				t.Errorf("parent impact = %v; want %v", classes, wantClasses)
			}
			if classes := warnings["outbounds.member"]; (len(classes) != 0) != tc.rebuildURLTest {
				t.Errorf("member impact = %v; want impact %t", classes, tc.rebuildURLTest)
			}
			operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
			if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
				t.Fatalf("candidate not published: %+v, %v", operation, err)
			}
			active, activeView := f.acquire(t)
			defer active.Release()
			activeParent, _ := activeView.outbounds.Outbound("select")
			activeMember, _ := activeView.outbounds.Outbound("member")
			if activeParent == previous || (activeMember == member) != (tc.beforeType == tc.afterType && !tc.rebuildURLTest) {
				t.Fatal("unexpected owner reuse")
			}
			for _, network := range networks {
				if leaf := group.RealTag(activeParent, network); leaf != tc.wantLeaf {
					t.Errorf("active %s leaf = %s; want %s", network, leaf, tc.wantLeaf)
				}
				if closed := errors.Is(registered[network].SetDeadline(time.Time{}), io.ErrClosedPipe); closed != willSwitch {
					t.Errorf("old %s connection closed = %t; want %t", network, closed, willSwitch)
				}
			}
		})
	}
}

func TestRuntimeURLTestWinnerInterruptsRetiredFlows(t *testing.T) {
	for _, interruptExternal := range []bool{true, false} {
		t.Run(fmt.Sprintf("interrupt_exist_connections=%t", interruptExternal), func(t *testing.T) {
			remote, peer := net.Pipe()
			defer remote.Close()
			defer peer.Close()
			target := M.ParseSocksaddr("198.51.100.5:443")
			f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.com"), func(o *runtimeTestSocks) error {
				o.dialHook = func(ctx context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
					if destination == target && o.Tag() == "a" {
						return remote, nil
					}
					// The native background probe cannot reach a real network or
					// race this case's explicitly controlled measurements.
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return nil
			})
			group.RegisterURLTest(service.FromContext[adapter.OutboundRegistry](f.ctx).(*outbound.Registry))
			options.Outbounds = append(options.Outbounds, option.Outbound{Tag: "auto", Type: C.TypeURLTest, Options: &option.URLTestOutboundOptions{
				Outbounds: []string{"a", "b"}, URL: "http://127.0.0.1:1", InterruptExistConnections: interruptExternal,
			}})
			initial := runtimeResourceEncode(t, f, options.Options)
			runtimeResourceNew(t, f, options)
			f.start(t)
			runtimeTestPublishBootstrapPlatformClosure(t, f)
			lease, view := f.acquire(t)
			previous, _ := view.outbounds.Outbound("auto")
			if previous.(*group.URLTest).Selected(N.NetworkTCP).Tag() != "a" {
				t.Fatal("expected initial fallback to a")
			}
			externalCtx := interrupt.ContextWithIsExternalConnection(t.Context(), true)
			conn, err := previous.DialContext(externalCtx, N.NetworkTCP, target)
			lease.Release()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			content := bytes.Replace(initial, []byte(`"tag":"a","server":"192.0.2.1","server_port":1080`), []byte(`"tag":"a","server":"192.0.2.1","server_port":1081`), 1)
			if bytes.Equal(initial, content) {
				t.Fatal("fixture did not update the initial winner's resource")
			}
			plan, err := f.box.planRuntimeConfig(t.Context(), "actor-a", f.identity(), content)
			if err != nil || !plan.Applicable {
				t.Fatalf("plan rejected: %+v, %v", plan, err)
			}
			operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
			if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
				t.Fatalf("candidate not published: %+v, %v", operation, err)
			}
			active, activeView := f.acquire(t)
			defer active.Release()
			current, _ := activeView.outbounds.Outbound("auto")
			if current == previous || current.(*group.URLTest).Selected(N.NetworkTCP).Tag() != "a" {
				t.Fatal("expected a replacement with the same initial winner")
			}
			if err = remote.SetDeadline(time.Time{}); err != nil {
				t.Fatalf("old flow closed while the winner remained a: %v", err)
			}
			history, _, _ := activeView.RuntimeURLTestHistory("auto")
			f.box.runtime.controlEffects.Lock()
			defer f.box.runtime.controlEffects.Unlock()
			history.StoreURLTestHistory("b", &adapter.URLTestHistory{Delay: 10})
			first := make(chan string, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				ctx, cancel := context.WithCancel(adapter.ContextWithRuntimeLease(t.Context(), active))
				group.PerformRuntimeUpdateChecks(ctx, history.Epoch(), "b")
				first <- current.(*group.URLTest).Selected(N.NetworkTCP).Tag()
				cancel()
				history.DeleteURLTestHistory("b")
				history.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 10})
				current.(*group.URLTest).PerformUpdateCheck()
			}()
			runtimeTestWait(t, done, "automatic a to b to a without using the manual control gate")
			if <-first != "b" || current.(*group.URLTest).Selected(N.NetworkTCP).Tag() != "a" {
				t.Fatal("expected the replacement to publish both physical winners")
			}
			if closed := errors.Is(remote.SetDeadline(time.Time{}), io.ErrClosedPipe); closed != interruptExternal {
				t.Fatalf("old flow closed=%t, want %t", closed, interruptExternal)
			}
		})
	}
}

// runtimeTestRetiredSelector is a selector retired earlier, which
// publication checks before those it retires.
type runtimeTestRetiredSelector struct {
	adapter.Outbound
	checked func()
}

func (s *runtimeTestRetiredSelector) PrepareSelection(group.SelectionTargets) (func(), func(), bool) {
	return nil, s.checked, false
}

// Publication records retired selections before the socket close effects. A
// new selection can act on those registrations as the previous effects drain.
func TestRuntimeSelectionDuringRetirementInterruptsRetiredFlows(t *testing.T) {
	content := runtimeTestConfig(1080, "example.com")
	content = bytes.Replace(content, []byte(`"default":"a"}`), []byte(`"default":"a","interrupt_exist_connections":true}`), 1)
	f := newRuntimeTestFixture(t, content, nil)
	f.start(t)
	runtimeTestPublishBootstrapPlatformClosure(t, f)
	lease, view := f.acquire(t)
	previous, _ := view.OutboundManager().Outbound("select")
	oldLeaf, _ := view.OutboundManager().Outbound("a")
	lease.Release()
	remote, internalPeer := net.Pipe()
	defer internalPeer.Close()
	oldLeaf.(*runtimeTestSocks).dialHook = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return remote, nil }
	internal, err := previous.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer internal.Close()
	coordinator := f.box.runtime
	selected := make(chan bool, 1)
	var once sync.Once
	coordinator.access.Lock()
	coordinator.retiredSelectors = []runtimeRetiredSelector{&runtimeTestRetiredSelector{Outbound: previous, checked: func() {
		once.Do(func() {
			active, activeView := f.acquire(t)
			id := activeView.componentIDs["outbound:select"]
			active.Release()
			selected <- coordinator.SelectRuntimeOutbound(id, "select", "b")
		})
	}}}
	coordinator.access.Unlock()
	content = bytes.Replace(content, []byte(`"server_port":1080`), []byte(`"server_port":1081`), 1)
	plan, err := f.box.planRuntimeConfig(t.Context(), "actor-a", f.identity(), content)
	if err != nil || !plan.Applicable {
		t.Fatalf("plan rejected: %+v, %v", plan, err)
	}
	operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
	if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
		t.Fatalf("candidate not published: %+v, %v", operation, err)
	}
	if !<-selected {
		t.Fatal("selection rejected")
	}
	deadline, _ := runtimeTestContext(t).Deadline()
	_ = internalPeer.SetDeadline(deadline)
	if _, err = internalPeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("retired flow survived the selection made during retirement: %v", err)
	}
}

func TestRuntimeSwitchDoesNotInterruptRetiredFlowsRetroactively(t *testing.T) {
	content := runtimeTestConfig(1080, "example.com")
	content = bytes.Replace(content, []byte(`"default":"a"}`), []byte(`"default":"a","interrupt_exist_connections":false}`), 1)
	f := newRuntimeTestFixture(t, content, nil)
	f.start(t)
	runtimeTestPublishBootstrapPlatformClosure(t, f)
	lease, view := f.acquire(t)
	oldLeaf, _ := view.OutboundManager().Outbound("a")
	lease.Release()
	peer, upstream, externalClosed := f.routeTCPPipe(t, t.Context(), oldLeaf.(*runtimeTestSocks))
	deadline, _ := runtimeTestContext(t).Deadline()
	_ = peer.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)
	forwards := func(stage string) {
		t.Helper()
		sent := make(chan error, 1)
		go func() { _, err := peer.Write([]byte("x")); sent <- err }()
		var payload [1]byte
		if _, err := io.ReadFull(upstream, payload[:]); err != nil || payload[0] != 'x' {
			t.Fatalf("retired external flow was interrupted %s: %q, %v", stage, payload, err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
	}
	publish := func(next []byte) adapter.RuntimeResourceID {
		t.Helper()
		plan, err := f.box.planRuntimeConfig(t.Context(), "actor-a", f.identity(), next)
		if err != nil || !plan.Applicable {
			t.Fatalf("plan rejected: %+v, %v", plan, err)
		}
		operation, err := f.box.applyRuntimeConfig(t.Context(), "actor-a", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID, Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest})
		if err != nil || operation.Active.Revision != plan.Expected.Revision+1 {
			t.Fatalf("candidate not published: %+v, %v", operation, err)
		}
		active, activeView := f.acquire(t)
		defer active.Release()
		return activeView.componentIDs["outbound:select"]
	}
	content = bytes.Replace(content, []byte(`"server_port":1080`), []byte(`"server_port":1081`), 1)
	if !f.box.runtime.SelectRuntimeOutbound(publish(content), "select", "b") {
		t.Fatal("selection rejected")
	}
	forwards("by a switch with the switch off")
	content = bytes.Replace(content, []byte(`"interrupt_exist_connections":false`), []byte(`"interrupt_exist_connections":true`), 1)
	id := publish(content)
	forwards("by enabling the switch after the switch")
	if !f.box.runtime.SelectRuntimeOutbound(id, "select", "a") {
		t.Fatal("selection rejected")
	}
	runtimeTestWait(t, externalClosed, "retired external flow interruption by a later switch")
}

func TestRuntimePortFlowKeepsOnlyBoundResourceClosure(t *testing.T) {
	content := bytes.Replace(runtimeTestConfig(1080, "example.com"), []byte(`"outbounds":[`), []byte(`"outbounds":[{"type":"direct","tag":"d"},`), 1)
	content = bytes.Replace(content, []byte(`"final":"select"`), []byte(`"final":"d"`), 1)
	f := newRuntimeTestFixture(t, content, nil)
	f.start(t)
	runtimeTestPublishBootstrapPlatformClosure(t, f)
	lease, view := f.acquire(t)
	unrelated := runtimeTestResource(t, f, view.componentIDs["outbound:a"])
	direct := runtimeTestResource(t, f, view.componentIDs["outbound:d"])
	lease.Release()
	handler := runtimeTestPortHandler{judge: func(network uint8, source, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
		return adapter.JudgeFlow(f.box.Router(), adapter.InboundContext{}, network, source, destination, firstPacket)
	}}
	dispatcher := tun.NewForwardDispatcher(handler, nil, logger.NOP(), tun.UDPNatOptions{}, 0)
	defer dispatcher.Close()
	packet := make([]byte, header.IPv4MinimumSize+header.ICMPv4MinimumSize)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)), TTL: 64, Protocol: uint8(header.ICMPv4ProtocolNumber),
		SrcAddr: netip.MustParseAddr("192.0.2.10"), DstAddr: netip.MustParseAddr("198.51.100.2"),
	})
	icmp := header.ICMPv4(ip.Payload())
	icmp.SetType(header.ICMPv4Echo)
	icmp.SetIdent(7)
	// Dispatch stages the actual port flow without sending the raw packet.
	if !dispatcher.NewStage(nil).Dispatch(packet) {
		t.Fatal("dispatcher did not establish the direct ICMP port flow")
	}
	content = bytes.Replace(content, []byte(`{"type":"direct","tag":"d"}`), []byte(`{"type":"direct","tag":"d","connect_timeout":"5s"}`), 1)
	content = bytes.Replace(content, []byte(`"server_port":1080`), []byte(`"server_port":1081`), 1)
	_, request := f.plan(t, content)
	runtimeTestReceiveApply(t, runtimeTestApplyAsync(f, t.Context(), request))
	runtimeTestWait(t, unrelated.owner.Closed(), "unrelated outbound retirement while port is live")
	select {
	case <-direct.owner.Closed():
		t.Fatal("dispatcher lost the retired port while it was in use")
	default:
	}
	dispatcher.Close()
	if err := dispatcher.WaitDetached(runtimeTestContext(t)); err != nil {
		t.Fatal(err)
	}
	runtimeTestWait(t, direct.owner.Closed(), "direct port retirement")
}

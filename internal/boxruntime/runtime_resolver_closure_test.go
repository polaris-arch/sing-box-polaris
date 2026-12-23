package boxruntime

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/option"
	protocolHTTP "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// A dialer captures one DNS transport object: the single implicit transport,
// route.default_domain_resolver or its own domain_resolver server. Replacing
// that transport must rebuild the dialer rather than reuse a closed transport.
func TestRuntimeDomainSOCKSReplacesCapturedDNSClosure(t *testing.T) {
	single := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `"server":"192.0.2.1"`, `"server":"proxy.example"`, 1)
	explicit := strings.Replace(single, `{"type":"udp","tag":"resolver","server":"192.0.2.53"}]`, `{"type":"udp","tag":"resolver","server":"192.0.2.53"},{"type":"udp","tag":"other","server":"192.0.2.55"}]`, 1)
	explicit = strings.Replace(explicit, `"route":{`, `"route":{"default_domain_resolver":"resolver",`, 1)
	explicit = strings.Replace(explicit, `"outbounds":[`, `"outbounds":[{"type":"direct","tag":"d","domain_resolver":"resolver"},`, 1)
	for _, base := range []string{single, explicit} {
		f := newRuntimeTestFixture(t, []byte(base), nil)
		f.start(t)
		_, before := f.acquire(t)
		next := strings.Replace(base, `"server":"192.0.2.53"`, `"server":"192.0.2.54"`, 1)
		_, request := f.plan(t, []byte(next))
		operation, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", request)
		if err != nil || operation.Active.Revision != 2 {
			t.Fatalf("domain candidate: %+v %v", operation, err)
		}
		_, after := f.acquire(t)
		for _, name := range []string{"outbound:a", "outbound:d"} {
			if id, exists := before.componentIDs[name]; exists && id == after.componentIDs[name] {
				t.Fatal("dialer retained its old captured DNS transport", name)
			}
		}
		if before.componentIDs["outbound:b"] != after.componentIDs["outbound:b"] {
			t.Fatal("numeric independent proxy rebuilt")
		}
	}
}

func TestRuntimeSoleHTTPSKeepsCapturedSelectorDetour(t *testing.T) {
	base := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `"type":"udp","tag":"resolver","server":"192.0.2.53"`, `"type":"https","tag":"resolver","server":"192.0.2.53","detour":"select"`, 1)
	for _, config := range []string{
		strings.Replace(base, `"route":{`, `"route":{"default_domain_resolver":"resolver",`, 1),
		strings.Replace(base, `"server":"192.0.2.2"`, `"server":"proxy.example"`, 1),
	} {
		f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.org"), nil)
		transport.RegisterHTTPS(service.FromContext[adapter.DNSTransportRegistry](f.ctx).(*dns.TransportRegistry))
		if err := json.UnmarshalContext(f.ctx, []byte(config), &options.Options); err != nil {
			t.Fatal(err)
		}
		_, configs, err := runtimeConfigNodes(f.ctx, runtimeResolveGraphDefaults(options.Options))
		if err != nil {
			t.Fatal(err)
		}
		resolver := configs["dns-transport:resolver"]
		if resolver.selectorDNS || !slices.Contains(resolver.node.Dependencies, "outbound:select") {
			t.Fatal("selector detour was released from a captured sole DNS transport", resolver.node)
		}
	}
}

// ECH without a static config fetches its config list through the transport
// it finds at handshake, even when the dialer resolves nothing.
func TestRuntimeECHDialerReplacesCapturedDNSTransport(t *testing.T) {
	for _, server := range []string{`"server":"192.0.2.10"`, `"server":"proxy.example","detour":"b"`} {
		base := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `"outbounds":[`, `"outbounds":[{"type":"http","tag":"e",`+server+`,"server_port":443,"tls":{"enabled":true,"server_name":"ech.example","ech":{"enabled":true}}},`, 1)
		f, options := newRuntimeTestConstruction(t, runtimeTestConfig(1080, "example.org"), nil)
		protocolHTTP.RegisterOutbound(service.FromContext[adapter.OutboundRegistry](f.ctx).(*outbound.Registry))
		if err := json.UnmarshalContext(f.ctx, []byte(base), &options.Options); err != nil {
			t.Fatal(err)
		}
		runtimeResourceNew(t, f, options)
		f.start(t)
		_, before := f.acquire(t)
		_, request := f.plan(t, []byte(strings.Replace(base, `"server":"192.0.2.53"`, `"server":"192.0.2.54"`, 1)))
		operation, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", request)
		if err != nil || operation.Active.Revision != 2 {
			t.Fatalf("transport candidate: %+v %v", operation, err)
		}
		_, after := f.acquire(t)
		if before.componentIDs["outbound:e"] == after.componentIDs["outbound:e"] {
			t.Fatal("ECH dialer retained its old captured DNS transport", server)
		}
	}
}

// SOCKS4 on an IP server looks up destinations by DNS rules and never builds
// DNS query options, so its domain_resolver neither owns nor validates anything.
func TestRuntimeSOCKS4IPServerCapturesNoDNSTransport(t *testing.T) {
	policy := "unused"
	for _, resolver := range []*option.DomainResolveOptions{{Mode: option.DomainResolverModeRules, Policy: &policy}, {Server: "resolver"}} {
		socks := &option.SOCKSOutboundOptions{Version: "4"}
		socks.Server = "192.0.2.1"
		socks.DomainResolver = resolver
		remote := &option.RemoteDNSServerOptions{}
		remote.Server = "192.0.2.53"
		options := option.Options{
			DNS:       &option.DNSOptions{Servers: []option.DNSServerOptions{{Type: "udp", Tag: "resolver", Options: remote}}},
			Outbounds: []option.Outbound{{Type: "socks", Tag: "s", Options: socks}},
		}
		node := runtimeHTTPNode(t, options, "outbound:s")
		if slices.Contains(node.Dependencies, "dns-transport:resolver") {
			t.Fatal("SOCKS4 kept an uncaptured DNS transport", node)
		}
	}
}

// ECH, Realm and Tailcat capture DNS dependencies independently of the peer address.
func TestRuntimeECHAndInboundRealmKeepTheirDNSCaptures(t *testing.T) {
	ech := &option.OutboundTLSOptions{ECH: &option.OutboundECHOptions{Enabled: true}}
	resolver := &option.RemoteDNSServerOptions{}
	resolver.Server = "192.0.2.53"
	dot := &option.RemoteTLSDNSServerOptions{}
	dot.Server = "192.0.2.60"
	dot.DomainResolver = &option.DomainResolveOptions{Server: "resolver"}
	dot.TLS = ech
	client := option.HTTPClient{Tag: "c"}
	client.Detour = "direct"
	client.TLS = ech
	realm := &option.Hysteria2InboundOptions{Realm: &option.Hysteria2InboundRealm{
		Hysteria2Realm: option.Hysteria2Realm{
			ServerURL: "https://control.invalid", RealmID: "fixture",
			STUNServers: option.LegacyListable[string]{"stun.invalid:3478"}, HTTPClient: &option.HTTPClientOptions{Tag: "c"},
		},
		STUNDomainResolver: &option.DomainResolveOptions{Server: "resolver"},
	}}
	options := option.Options{
		DNS: &option.DNSOptions{Servers: []option.DNSServerOptions{{Type: "udp", Tag: "resolver", Options: resolver}, {Type: "tls", Tag: "dot", Options: dot}}},
		Outbounds: []option.Outbound{
			{Type: "direct", Tag: "direct", Options: &option.DirectOutboundOptions{}},
			{Type: C.TypeTailcat, Tag: "tail", Options: &option.TailcatOutboundOptions{DialerOptions: option.DialerOptions{
				Detour: "direct", DomainResolver: &option.DomainResolveOptions{Server: "resolver"},
			}}},
		},
		HTTPClients: []option.HTTPClient{client},
		Inbounds:    []option.Inbound{{Type: "hysteria2", Tag: "realm", Options: realm}},
	}
	for name, want := range map[string][]string{
		"outbound:tail":     {"outbound:direct", "dns-transport:resolver"},
		"dns-transport:dot": {"dns-router"},
		"http-manager":      {"dns-router"},
		"inbound:realm":     {"http-manager", "dns-router", "dns-transport:resolver"},
	} {
		node := runtimeHTTPNode(t, options, name)
		for _, dependency := range want {
			if !slices.Contains(node.Dependencies, dependency) {
				t.Errorf("%s does not keep its captured %s: %v", name, dependency, node.Dependencies)
			}
		}
	}
}

// Realm control ECH names its resolver transport, so the Realm walk follows
// that edge instead of every DNS transport behind the router.
func TestRuntimeRealmControlECHFollowsOnlyItsResolver(t *testing.T) {
	options := runtimeRealmDependencyOptions()
	realm := options.Outbounds[2].Options.(*option.Hysteria2OutboundOptions)
	realm.DomainResolver = nil
	realm.Realm.STUNServers = []string{"127.0.0.1:3478"}
	realm.Realm.HTTPClient = &option.HTTPClientOptions{Tag: "control"}
	control := option.HTTPClient{Tag: "control"}
	control.Detour = "carrier-a"
	control.TLS = &option.OutboundTLSOptions{ECH: &option.OutboundECHOptions{Enabled: true}}
	options.HTTPClients = []option.HTTPClient{control}
	options.Route.DefaultHTTPClient = "control"
	for i := range 2 {
		options.Outbounds[i].Type = C.TypeSOCKS
		options.Outbounds[i].Options = &option.SOCKSOutboundOptions{Version: "5", Server: "127.0.0.1", ServerPort: 9}
	}
	// Only "bootstrap" detours through Realm; ECH queries "local".
	options.DNS.Servers[0].Options.(*option.RemoteDNSServerOptions).Detour = "realm"
	local := &option.RemoteDNSServerOptions{}
	local.Server = "192.0.2.99"
	options.DNS.Servers = append(options.DNS.Servers, option.DNSServerOptions{Type: "udp", Tag: "local", Options: local})
	options.Route.DefaultDomainResolver = &option.DomainResolveOptions{Server: "local"}
	node := runtimeHTTPNode(t, options, "http-manager")
	if !slices.Contains(node.Dependencies, "dns-transport:local") {
		t.Fatal("control ECH lost its captured transport", node.Dependencies)
	}
	local.Detour = "realm"
	if _, _, err := runtimeConfigNodes(context.Background(), runtimeResolveGraphDefaults(options)); err == nil || !strings.Contains(err.Error(), "Realm dependency cycle") {
		t.Fatal("control ECH through Realm itself was not reported as a cycle", err)
	}
	// A client that dials resolves by DNS rules, so the router stays expanded.
	local.Detour = ""
	options.HTTPClients = append(options.HTTPClients, option.HTTPClient{Tag: "dialing"})
	if _, _, err := runtimeConfigNodes(context.Background(), runtimeResolveGraphDefaults(options)); err == nil || !strings.Contains(err.Error(), "Realm dependency cycle") {
		t.Fatal("a dialing HTTP client hid the router from the Realm walk", err)
	}
}

// A late-bound transport is not behind the router, so Realm ECH keeps an
// edge to its explicit resolver.
func TestRuntimeRealmECHKeepsLateBoundResolver(t *testing.T) {
	options := runtimeRealmDependencyOptions()
	realm := options.Outbounds[2].Options.(*option.Hysteria2OutboundOptions)
	realm.Server = "192.0.2.1"
	realm.ServerPort = 443
	realm.TLS.ECH = &option.OutboundECHOptions{Enabled: true}
	realm.DomainResolver = &option.DomainResolveOptions{Server: "replacement"}
	realm.Realm.STUNServers = []string{"127.0.0.1:3478"}
	options.Outbounds = append(options.Outbounds, option.Outbound{Type: "selector", Tag: "sel", Options: &option.SelectorOutboundOptions{Outbounds: []string{"carrier-a"}}})
	options.DNS.Servers[1].Options.(*option.RemoteDNSServerOptions).Detour = "sel"
	options.Route.DefaultDomainResolver = &option.DomainResolveOptions{Server: "bootstrap"}
	if node := runtimeHTTPNode(t, options, "outbound:realm"); !slices.Contains(node.Dependencies, "dns-transport:replacement") {
		t.Fatal("Realm ECH lost its late-bound resolver", node.Dependencies)
	}
}

func TestRuntimeDomainDNSTransportCapturesBootstrapAndRouter(t *testing.T) {
	base := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `[{"type":"udp","tag":"resolver","server":"192.0.2.53"}]`, `[{"type":"udp","tag":"bootstrap","server":"192.0.2.53"},{"type":"tcp","tag":"resolver","server":"dns.example","domain_resolver":"bootstrap"}]`, 1)
	f := newRuntimeTestFixture(t, []byte(base), nil)
	f.start(t)
	_, view := f.acquire(t)
	resolver := runtimeTestResource(t, f, view.componentIDs["dns-transport:resolver"])
	dns := runtimeTestResource(t, f, view.componentIDs["dns-router"])
	if resolver != dns {
		t.Fatal("actual DNS router/transport capture cycle was not condensed")
	}
	bootstrap := runtimeTestResource(t, f, view.componentIDs["dns-transport:bootstrap"])
	if bootstrap == resolver {
		t.Fatal("independent bootstrap artificially folded into cycle")
	}
}

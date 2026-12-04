package boxruntime

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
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

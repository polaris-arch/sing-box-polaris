package boxruntime

import (
	"context"
	"slices"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
)

func TestRuntimeEndpointReferencesUseActualEndpointCohort(t *testing.T) {
	options := runtimeResolveGraphDefaults(option.Options{
		Endpoints: []option.Endpoint{{Type: C.TypeWireGuard, Tag: "vpn", Options: &option.WireGuardEndpointOptions{}}},
		Outbounds: []option.Outbound{{Type: C.TypeSelector, Tag: "select", Options: &option.SelectorOutboundOptions{Outbounds: []string{"vpn"}}}},
	})
	nodes, configs, err := runtimeConfigNodes(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := configs["endpoint:vpn"].endpoint
	if endpoint == nil || endpoint.Tag != "vpn" || endpoint.Type != C.TypeWireGuard {
		t.Fatal("resolved endpoint lost its constructor input")
	}
	if dependencies := configs["outbound:select"].node.Dependencies; !slices.Equal(dependencies, []string{"endpoint:vpn"}) {
		t.Fatal("selector constructor inventory lost the resolved endpoint reference:", dependencies)
	}
	found := false
	for _, node := range nodes {
		if node.Name == "outbound:select" {
			for _, dependency := range node.Dependencies {
				if dependency == "outbound:vpn" {
					t.Fatal("endpoint reference retained wrong namespace")
				}
				if dependency == "endpoint:vpn" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatal("selector did not retain endpoint dependency")
	}
	if _, err := runtimegraph.DependencyCohorts(nodes); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeEndpointOutboundAmbiguityRejectedBeforeConstruction(t *testing.T) {
	options := runtimeResolveGraphDefaults(option.Options{Endpoints: []option.Endpoint{{Type: C.TypeWireGuard, Tag: "vpn", Options: &option.WireGuardEndpointOptions{}}}, Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "vpn", Options: &option.DirectOutboundOptions{}}}})
	if _, _, err := runtimeConfigNodes(context.Background(), options); err == nil {
		t.Fatal("ambiguous endpoint/outbound namespace accepted")
	}
}

func TestRuntimeTailscaleDNSCapturesEndpointAndResolverRouter(t *testing.T) {
	options := runtimeResolveGraphDefaults(option.Options{
		Endpoints: []option.Endpoint{{Type: C.TypeTailscale, Tag: "tail", Options: &option.TailscaleEndpointOptions{}}},
		DNS:       &option.DNSOptions{Servers: []option.DNSServerOptions{{Type: C.DNSTypeTailscale, Tag: "tail-dns", Options: &option.TailscaleDNSServerOptions{Endpoint: "tail"}}}},
	})
	nodes, configs, err := runtimeConfigNodes(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	foundEndpoint, foundRouter := false, false
	for _, dependency := range configs["dns-transport:tail-dns"].node.Dependencies {
		if dependency == "endpoint:tail" {
			foundEndpoint = true
		}
		if dependency == "dns-router" {
			foundRouter = true
		}
	}
	if !foundEndpoint || !foundRouter {
		t.Fatal("Tailscale DNS omitted its actual constructor captures")
	}
	if _, err := runtimegraph.DependencyCohorts(nodes); err != nil {
		t.Fatal(err)
	}
	options.DNS.Servers[0].Options = &option.TailscaleDNSServerOptions{}
	if _, _, err := runtimeConfigNodes(context.Background(), options); err == nil {
		t.Fatal("missing endpoint admitted")
	}
}

func TestRuntimePushedDNSAndEndpointShareCallbackCohort(t *testing.T) {
	options := runtimeResolveGraphDefaults(option.Options{
		Endpoints: []option.Endpoint{{Type: C.TypeOpenConnect, Tag: "vpn", Options: &option.OpenConnectEndpointOptions{}}},
		DNS:       &option.DNSOptions{Servers: []option.DNSServerOptions{{Type: C.DNSTypeOpenConnect, Tag: "pushed", Options: &option.OpenConnectDNSServerOptions{Endpoint: "vpn"}}}},
	})
	nodes, _, err := runtimeConfigNodes(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	cohorts, err := runtimegraph.DependencyCohorts(nodes)
	if err != nil {
		t.Fatal(err)
	}
	paired := false
	for _, cohort := range cohorts {
		endpoint, dns := false, false
		for _, name := range cohort.Members {
			endpoint = endpoint || name == "endpoint:vpn"
			dns = dns || name == "dns-transport:pushed"
		}
		if endpoint && dns {
			paired = true
		}
	}
	if !paired {
		t.Fatal("endpoint callback and DNS owner can be reused separately")
	}
}

func TestRuntimeMeshEndpointsMaySharePushedDNSCohort(t *testing.T) {
	options := runtimeResolveGraphDefaults(option.Options{
		Endpoints: []option.Endpoint{
			{Type: C.TypeIKEv2Client, Tag: "ike", Options: &option.IKEv2ClientEndpointOptions{
				DialerOptions: option.DialerOptions{DomainResolver: &option.DomainResolveOptions{Server: "oc-dns"}},
				ServerOptions: option.ServerOptions{Server: "192.0.2.1"},
			}},
			{Type: C.TypeOpenConnect, Tag: "oc", Options: &option.OpenConnectEndpointOptions{
				DialerOptions: option.DialerOptions{DomainResolver: &option.DomainResolveOptions{Server: "ike-dns"}},
				Server:        "https://192.0.2.2",
			}},
		},
		DNS: &option.DNSOptions{Servers: []option.DNSServerOptions{
			{Type: C.DNSTypeIKEv2, Tag: "ike-dns", Options: &option.IKEv2DNSServerOptions{Endpoint: "ike"}},
			{Type: C.DNSTypeOpenConnect, Tag: "oc-dns", Options: &option.OpenConnectDNSServerOptions{Endpoint: "oc"}},
		}},
	})
	nodes, _, err := runtimeConfigNodes(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	cohorts, err := runtimegraph.DependencyCohorts(nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(cohorts, func(cohort runtimegraph.Cohort) bool {
		return slices.Contains(cohort.Members, "endpoint:ike") && slices.Contains(cohort.Members, "endpoint:oc")
	}) {
		t.Fatal("the two endpoints did not use a shared resource identity")
	}
}

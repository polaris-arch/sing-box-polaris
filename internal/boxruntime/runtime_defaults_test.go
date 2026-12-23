package boxruntime

import (
	"context"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestRuntimeOmittedDefaultsPreserveSourceOrderNotSortedNodes(t *testing.T) {
	content := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `,"final":"resolver"`, "", 1)
	content = strings.Replace(content, `"final":"select",`, "", 1)
	content = strings.ReplaceAll(content, `"tag":"a"`, `"tag":"z-first"`)
	content = strings.ReplaceAll(content, `"a"`, `"z-first"`)
	f := newRuntimeTestFixture(t, []byte(content), nil)
	f.start(t)
	_, view := f.acquire(t)
	if view.outbounds.Default().Tag() != "z-first" {
		t.Fatal("dependency sorting changed implicit first outbound")
	}
	if view.transports.Default().Tag() != "resolver" {
		t.Fatal("implicit DNS default changed")
	}
}

func TestRuntimeImplicitFallbacksAreDetachedGraphMembers(t *testing.T) {
	original := option.Options{}
	normalized := runtimeResolveGraphDefaults(original)
	if original.Route != nil || original.DNS != nil || len(original.Outbounds) != 0 {
		t.Fatal("normalization mutated source snapshot")
	}
	if len(normalized.Outbounds) != 1 || normalized.Outbounds[0].Type != C.TypeDirect || normalized.Route.Final != "direct" {
		t.Fatal("direct fallback changed")
	}
	if len(normalized.DNS.Servers) != 1 || normalized.DNS.Servers[0].Type != C.DNSTypeLocal || normalized.DNS.Final != "local" {
		t.Fatal("local fallback changed")
	}
}

func TestRuntimeExplicitMissingDefaultDoesNotGainFallback(t *testing.T) {
	options := option.Options{Route: &option.RouteOptions{Final: "missing"}, DNS: &option.DNSOptions{}}
	options.DNS.Final = "missing"
	normalized := runtimeResolveGraphDefaults(options)
	if len(normalized.Outbounds) != 0 || len(normalized.DNS.Servers) != 0 {
		t.Fatal("explicit missing final silently gained fallback")
	}
}

func TestRuntimeImplicitDirectAndLocalAreEligibleWithoutPresenceExceptions(t *testing.T) {
	if _, problems := runtimeConfigCompatibility(context.Background(), []byte(`{}`), []byte(`{}`), option.Options{}); len(problems) != 0 {
		t.Fatal(problems)
	}
}

func TestRuntimeExplicitLocalAndMDNSAreEligible(t *testing.T) {
	for _, kind := range []string{C.DNSTypeLocal, C.DNSTypeMDNS} {
		options := option.Options{DNS: &option.DNSOptions{Servers: []option.DNSServerOptions{{Type: kind}}}}
		if _, problems := runtimeConfigCompatibility(context.Background(), []byte(`{}`), []byte(`{}`), options); len(problems) != 0 {
			t.Fatal(kind, problems)
		}
	}
}

func TestRuntimeWireGuardEndpointEligibilityIsNotBlanketStructural(t *testing.T) {
	options := option.Options{Endpoints: []option.Endpoint{{Type: C.TypeWireGuard, Options: &option.WireGuardEndpointOptions{}}}}
	_, problems := runtimeConfigCompatibility(context.Background(), []byte(`{}`), []byte(`{"endpoints":[]}`), options)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
}

func TestRuntimeLogLevelIsDailyButOutputRemainsStructural(t *testing.T) {
	before := []byte(`{"log":{"level":"info","output":"stderr"}}`)
	after := []byte(`{"log":{"level":"debug","output":"stderr"}}`)
	options := option.Options{Log: &option.LogOptions{Level: "debug", Output: "stderr"}}
	if _, problems := runtimeConfigCompatibility(context.Background(), before, after, options); len(problems) != 0 {
		t.Fatal(problems)
	}
	after = []byte(`{"log":{"level":"debug","output":"stdout"}}`)
	_, problems := runtimeConfigCompatibility(context.Background(), before, after, options)
	if len(problems) != 1 || problems[0].Code != "RESTART_REQUIRED" || problems[0].Path != "log.output" {
		t.Fatal(problems)
	}
}

func TestRuntimeSchemaChangeLeavesResourcesInPlace(t *testing.T) {
	base := string(runtimeTestConfig(1080, "example.org"))
	f := newRuntimeTestFixture(t, []byte(base), nil)
	f.start(t)
	_, before := f.acquire(t)
	candidate := strings.Replace(base, "{", `{"$schema":"https://example.invalid/schema.json",`, 1)
	plan, apply := f.plan(t, []byte(candidate))
	op, err := f.box.applyRuntimeConfig(context.Background(), "actor-a", apply)
	if err != nil || op.Active.EffectiveDigest != plan.CandidateDigest {
		t.Fatalf("schema edit not accepted: %+v %v", op, err)
	}
	_, after := f.acquire(t)
	for name, id := range before.componentIDs {
		if after.componentIDs[name] != id {
			t.Fatal("schema edit replaced", name)
		}
	}
}

func TestRuntimeDefaultMarkCannotConflictWithNativeRedirect(t *testing.T) {
	tun := &option.TunInboundOptions{AutoRoute: true, AutoRedirect: true}
	options := option.Options{
		Route:    &option.RouteOptions{DefaultMark: 1},
		Inbounds: []option.Inbound{{Type: C.TypeTun, Tag: "t", Options: tun}},
	}
	_, problems := runtimeConfigCompatibility(context.Background(), []byte(`{}`), []byte(`{"route":{"default_mark":1}}`), options)
	if len(problems) != 1 || problems[0].Path != "route.default_mark" {
		t.Fatalf("native redirect conflict missed: %+v", problems)
	}
	tun.AutoRedirect = false
	if _, problems = runtimeConfigCompatibility(context.Background(), []byte(`{}`), []byte(`{"route":{"default_mark":1}}`), options); len(problems) != 0 {
		t.Fatalf("plain default_mark was blocked: %+v", problems)
	}
}

package boxruntime

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func TestRuntimePlanDependencyDigestBindsCandidateGraph(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	first, _ := f.plan(t, runtimeTestConfig(1081, "example.org"))
	same, _ := f.plan(t, runtimeTestConfig(1081, "example.org"))
	changed, _ := f.plan(t, runtimeTestConfig(1082, "example.org"))
	if first.DependencyDigest == "" || first.DependencyDigest != same.DependencyDigest {
		t.Fatal("identical candidate dependency graph has unstable identity")
	}
	if first.DependencyDigest == changed.DependencyDigest {
		t.Fatal("dependency receipt omitted constructor configuration")
	}
}

func TestRuntimeDependencyDigestRejectsMissingDependencyAndBindsSources(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	var options option.Options
	if err := json.UnmarshalContext(f.box.runtime.ctx, runtimeTestConfig(1080, "example.org"), &options); err != nil {
		t.Fatal(err)
	}
	cohorts, _, err := runtimeDependencyCohorts(f.box.runtime.ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	first := runtimePlannedDependencyDigest(cohorts, "source-one")
	second := runtimePlannedDependencyDigest(cohorts, "source-two")
	if first == second {
		t.Fatal("source binding missing")
	}
	for i := range options.Outbounds {
		if selector, ok := options.Outbounds[i].Options.(*option.SelectorOutboundOptions); ok {
			selector.Outbounds = []string{"missing"}
		}
	}
	if _, _, err := runtimeDependencyCohorts(f.box.runtime.ctx, options); err == nil {
		t.Fatal("missing captured dependency admitted")
	}
}

func TestRuntimePlanRejectsMissingDefaultBeforeConstruction(t *testing.T) {
	f := newRuntimeTestFixture(t, runtimeTestConfig(1080, "example.org"), nil)
	f.start(t)
	for _, field := range []string{`"final":"select"`, `"final":"resolver"`} {
		content := strings.Replace(string(runtimeTestConfig(1080, "example.org")), field, `"final":"missing"`, 1)
		plan, err := f.box.planRuntimeConfig(context.Background(), "actor-a", f.identity(), []byte(content))
		if err != nil {
			t.Fatal(err)
		}
		if plan.Applicable || plan.DependencyDigest != "" || len(plan.Errors) != 1 ||
			plan.Errors[0].Code != "INVALID_DEPENDENCY_GRAPH" || plan.Errors[0].Path != "inbounds" {
			t.Fatalf("missing default admitted: %+v", plan)
		}
	}
	if f.count("a") != 1 || f.count("b") != 1 {
		t.Fatal("planning constructed a candidate")
	}
}

func TestRuntimePlanRejectsConflictingDNSOptimisticCache(t *testing.T) {
	base := runtimeTestConfig(1080, "example.org")
	f := newRuntimeTestFixture(t, base, nil)
	f.start(t)
	for _, flag := range []string{"disable_cache", "disable_expire"} {
		t.Run(flag, func(t *testing.T) {
			content := strings.Replace(string(base), `"final":"resolver"}`, `"final":"resolver","optimistic":true,"`+flag+`":true}`, 1)
			plan, err := f.box.planRuntimeConfig(runtimeTestContext(t), "actor-a", f.identity(), []byte(content))
			if err != nil {
				t.Fatal(err)
			}
			if plan.Applicable || plan.PlanID != "" || plan.DependencyDigest != "" || len(plan.Errors) != 1 {
				t.Fatalf("conflicting DNS cache options reached apply: %+v", plan)
			}
			problem := plan.Errors[0]
			if problem.Code != "INVALID_CONFIG" || problem.Path != "dns.optimistic" || !strings.Contains(problem.Message, flag) {
				t.Fatalf("expected DNS cache conflict, got %+v", problem)
			}
		})
	}
}

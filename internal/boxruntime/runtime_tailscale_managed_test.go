//go:build with_tailscale && (darwin || linux)

package boxruntime

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	protocolTS "github.com/sagernet/sing-box/protocol/tailscale"
	"github.com/sagernet/sing/common/json"
)

func newRuntimeTailscaleManagedDomain(t *testing.T) *adapter.TailscaleDirectoryDomain {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	domain, err := adapter.NewTailscaleDirectoryDomain(base, "k0c-owner")
	if err != nil {
		t.Fatal(err)
	}
	if err = domain.SetFailureHandler(func(error) error { return protocolTS.PoisonDirectoryDomain(domain.PhysicalRoot()) }); err != nil {
		t.Fatal(err)
	}
	if err = domain.Activate(); err != nil {
		t.Fatal(err)
	}
	return domain
}

// Under the managed directory domain (the iOS host shape; GOOS=ios builds the
// same darwin lease) DRAINED also means the directory census row is
// SealedDrained, and the released lease admits the same directory again.
func TestRuntimeTailscaleManagedDrainedRetirementSealsDirectoryCensus(t *testing.T) {
	domain := newRuntimeTailscaleManagedDomain(t)
	f, children, candidate := newRuntimeTailscaleHotFixtureIn(t, false, domain, nil)
	runtimeTailscaleApply(t, f, candidate("node"))
	first := children.registration(t, 0)
	live := first.request.DirectoryScopes()
	physical := filepath.Join(domain.PhysicalRoot(), "node")
	if len(live) != 1 || live[0].WriterState == "SealedDrained" || live[0].DirectoryIdentity == "" || live[0].StateDirectory != physical {
		t.Fatalf("live managed child did not hold the physical directory lease: %+v", live)
	}

	removal := runtimeTailscaleApply(t, f, candidate())
	waitRetryState(t, f.box.runtime, func() bool { return runtimeTailscaleRetirement(f, removal) == "DRAINED" })
	if !first.closed() || first.request.CloseResult() != nil {
		t.Fatal("DRAINED before the physical close completed cleanly")
	}
	stores, directories := first.request.StoreScopes(), first.request.DirectoryScopes()
	if len(stores) != 1 || stores[0].WriterState != "SealedDrained" {
		t.Fatalf("DRAINED left the state store writer open: %+v", stores)
	}
	if len(directories) != 1 || directories[0].WriterState != "SealedDrained" || directories[0].Failure != "" ||
		directories[0].DirectoryIdentity != live[0].DirectoryIdentity || directories[0].StateDirectory != physical {
		t.Fatalf("DRAINED did not seal the managed directory census row: %+v", directories)
	}

	runtimeTailscaleApply(t, f, candidate("node"))
	second := children.registration(t, 1)
	again := second.request.DirectoryScopes()
	if second.closed() || len(again) != 1 || again[0].StateDirectory != physical || again[0].WriterState == "SealedDrained" {
		t.Fatalf("re-added writer did not reacquire the released managed directory: %+v", again)
	}
}

// A managed-domain addition the domain cannot map is refused at Plan with its
// own reason. It never reaches construction, so it cannot revoke the domain:
// the running writer keeps its mapping and a later valid addition is admitted.
// Every runtime-born child also carries the accepted Plan digest.
func TestRuntimeTailscaleManagedPlanRejectsUnmappableAdditionAndKeepsDomain(t *testing.T) {
	domain := newRuntimeTailscaleManagedDomain(t)
	f, children, candidate := newRuntimeTailscaleHotFixtureIn(t, false, domain, nil)
	added := runtimeTailscaleApply(t, f, candidate("node"))
	first := children.registration(t, 0)
	if first.planDigest == "" || first.planDigest != added.CandidateDigest {
		t.Fatalf("hot-added child lacks the accepted Plan digest: %q, want %q", first.planDigest, added.CandidateDigest)
	}
	nodeState := filepath.Join(domain.LogicalRoot(), "node")
	outside := filepath.Join(filepath.Dir(domain.LogicalRoot()), "elsewhere")
	for name, edit := range map[string]func(*option.TailscaleEndpointOptions){
		"ssh server": func(o *option.TailscaleEndpointOptions) {
			o.SSHServer = &option.TailscaleSSHServerOptions{Enabled: true}
		},
		"empty state": func(o *option.TailscaleEndpointOptions) { o.StateDirectory = "" },
		"state outside": func(o *option.TailscaleEndpointOptions) {
			o.StateDirectory, o.TaildropDirectory = outside, filepath.Join(outside, "Taildrop")
		},
		"taildrop outside": func(o *option.TailscaleEndpointOptions) {
			o.TaildropDirectory = filepath.Join(domain.LogicalRoot(), "drop")
		},
		"nested state root": func(o *option.TailscaleEndpointOptions) {
			o.StateDirectory = filepath.Join(nodeState, "bad")
			o.TaildropDirectory = filepath.Join(o.StateDirectory, "Taildrop")
		},
	} {
		var value option.Options
		if err := json.UnmarshalContext(f.ctx, candidate("node", "bad"), &value); err != nil {
			t.Fatal(err)
		}
		edit(value.Endpoints[1].Options.(*option.TailscaleEndpointOptions))
		content, err := json.MarshalContext(f.ctx, value)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := f.box.planRuntimeConfig(context.Background(), "actor-a", f.identity(), content)
		if err != nil || plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "RESTART_REQUIRED" ||
			plan.Errors[0].Path != "endpoints.bad" || plan.Errors[0].Message == "" {
			t.Fatalf("%s: unmappable managed addition was not refused at Plan: %+v, %v", name, plan.Errors, err)
		}
	}
	mapping := adapter.TailscaleDirectoryMappingFromContext(first.ctx)
	if _, _, ok := mapping.Resolve(nodeState, filepath.Join(nodeState, "Taildrop")); !domain.Active() || !ok || first.closed() {
		t.Fatal("a refused addition revoked the managed domain of the running writer")
	}
	runtimeTailscaleApply(t, f, candidate("node", "good"))
	second := children.registration(t, 1)
	if scopes := second.request.DirectoryScopes(); len(scopes) != 1 || scopes[0].StateDirectory != filepath.Join(domain.PhysicalRoot(), "good") {
		t.Fatalf("a valid addition was not mapped under the surviving domain: %+v", scopes)
	}
}

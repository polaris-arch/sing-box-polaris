//go:build with_tailscale && (darwin || linux)

package boxruntime

import (
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	protocolTS "github.com/sagernet/sing-box/protocol/tailscale"
)

// Under the managed directory domain (the iOS host shape; GOOS=ios builds the
// same darwin lease) DRAINED also means the directory census row is
// SealedDrained, and the released lease admits the same directory again.
func TestRuntimeTailscaleManagedDrainedRetirementSealsDirectoryCensus(t *testing.T) {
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
	f, children, candidate := newRuntimeTailscaleHotFixtureIn(t, false, domain)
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

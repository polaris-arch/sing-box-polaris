package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func TestCLIRuntimePersistenceRequiresOneRegularFileSource(t *testing.T) {
	oldPaths, oldDirectories := configPaths, configDirectories
	defer func() { configPaths, configDirectories = oldPaths, oldDirectories }()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	entry := &OptionsEntry{path: path, content: []byte("{}")}
	configPaths = []string{path}
	configDirectories = nil
	if persist, mode, err := cliRuntimePersistence([]*OptionsEntry{entry}); err != nil || persist == nil || mode != "exact_configuration_file" {
		t.Fatal("single source not bound", mode, err)
	}
	configDirectories = []string{filepath.Dir(path)}
	if persist, mode, err := cliRuntimePersistence([]*OptionsEntry{entry}); err != nil || persist != nil || mode != "" {
		t.Fatal("directory merge bound", mode, err)
	}
	configDirectories = nil
	configPaths = []string{"stdin"}
	if persist, mode, err := cliRuntimePersistence([]*OptionsEntry{{path: "stdin"}}); err != nil || persist == nil || mode != "app_authoritative_regeneration" {
		t.Fatal("stdin not bound to its regenerating owner", mode, err)
	}
	configDirectories = []string{filepath.Dir(path)}
	if persist, mode, err := cliRuntimePersistence([]*OptionsEntry{{path: "stdin"}, entry}); err != nil || persist != nil || mode != "" {
		t.Fatal("stdin merged with a directory bound", mode, err)
	}
	configDirectories = nil
	configPaths = []string{path, "other.json"}
	if persist, mode, err := cliRuntimePersistence([]*OptionsEntry{entry, entry}); err != nil || persist != nil || mode != "" {
		t.Fatal("merged source bound", mode, err)
	}
}

func cliRuntimeTestConfig(domain string) []byte {
	return []byte(`{"log":{"disabled":true},"certificate":{"store":"none"},` +
		`"dns":{"servers":[{"type":"udp","tag":"resolver","server":"192.0.2.53"}],"final":"resolver"},` +
		`"outbounds":[{"type":"socks","tag":"proxy","server":"192.0.2.1","server_port":1080,"version":"5"}],` +
		`"route":{"final":"proxy","rule_set":[{"type":"inline","tag":"sites","rules":[{"domain_suffix":["` + domain + `"]}]}],` +
		`"rules":[{"rule_set":"sites","action":"route","outbound":"proxy"}]}}`)
}

// The helper starts Core with `run -c stdin`; each hot apply must be closed
// by the App owner acknowledgement so the next one is not held behind it.
func TestCLIStdinRuntimeAppliesSettleThroughOwnerAcknowledgement(t *testing.T) {
	oldContext, oldPaths, oldDirectories := globalCtx, configPaths, configDirectories
	t.Cleanup(func() { globalCtx, configPaths, configDirectories = oldContext, oldPaths, oldDirectories })
	globalCtx = include.Context(context.Background())
	configPaths, configDirectories = []string{"stdin"}, nil
	content := cliRuntimeTestConfig("start.example.test")
	options, err := json.UnmarshalExtendedContext[option.Options](globalCtx, content)
	if err != nil {
		t.Fatal(err)
	}
	persist, mode, err := cliRuntimePersistence([]*OptionsEntry{{path: "stdin", content: content, options: options}})
	if err != nil {
		t.Fatal(err)
	}
	instance, cancel, err := create(options, persist, mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := instance.CloseWithResult(); err != nil {
			t.Errorf("close runtime: %v", err)
		}
	})
	ctx := context.Background()
	const actor = "app-owner"
	status, err := instance.GetRuntimeConfigStatus(actor, "", "")
	if err != nil || status.PersistenceMode != "app_authoritative_regeneration" {
		t.Fatalf("stdin runtime persistence mode = %q, %v", status.PersistenceMode, err)
	}
	active := instance.RuntimeCapabilities().Identity
	for index, domain := range []string{"first.example.test", "second.example.test"} {
		plan, err := instance.PlanRuntimeConfig(ctx, actor, active, cliRuntimeTestConfig(domain))
		if err != nil || !plan.Applicable || plan.NoOp || len(plan.Errors) != 0 {
			t.Fatalf("apply %d was not plannable: %+v, %v", index, plan, err)
		}
		operation, err := instance.ApplyRuntimeConfig(ctx, actor, box.RuntimeConfigApply{
			ContractVersion: plan.ContractVersion, PlanID: plan.PlanID, TransactionID: plan.TransactionID,
			Expected: plan.Expected, CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
		})
		if err != nil {
			t.Fatalf("apply %d: %v", index, err)
		}
		if operation.State != "COMMITTED_DURABILITY_PENDING" || operation.Durable || !operation.OwnerReloadAcknowledged ||
			operation.PersistenceMode != "app_authoritative_regeneration" || operation.Active.Revision != active.Revision+1 {
			t.Fatalf("apply %d receipt cannot be settled by the owner: %+v", index, operation)
		}
		desired := strings.Repeat("ab", 32)
		committed, err := instance.AcknowledgeRuntimePersistence(ctx, actor, box.RuntimePersistenceAcknowledgement{
			ContractVersion: operation.ContractVersion, TransactionID: operation.TransactionID, Active: operation.Active,
			PersistenceMode: operation.PersistenceMode, DesiredStateDigest: desired, DesiredStateRevision: domain,
		})
		if err != nil || committed.State != "COMMITTED" || !committed.Durable || committed.DesiredStateRevision != domain {
			t.Fatalf("owner acknowledgement %d did not make the generation durable: %+v, %v", index, committed, err)
		}
		active = operation.Active
	}
}

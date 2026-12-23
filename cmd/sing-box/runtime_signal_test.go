package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	boxService "github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

type startupFailureService struct {
	boxService.Adapter
	cleanup func() error
}

func (s *startupFailureService) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(s.cleanup)
		return context.Canceled
	}
	return nil
}

func TestCreateReportsStartupCleanupFailure(t *testing.T) {
	for _, test := range []struct {
		name     string
		closeErr error
	}{
		{name: "clean"},
		{name: "failed", closeErr: errors.New("injected startup cleanup failure")},
	} {
		t.Run(test.name, func(t *testing.T) {
			oldContext, oldLogger := globalCtx, log.StdLogger()
			t.Cleanup(func() {
				globalCtx = oldContext
				log.SetStdLogger(oldLogger)
			})
			var output bytes.Buffer
			logger := log.NewDefaultFactory(context.Background(), log.Formatter{DisableColors: true}, &output, "", nil, false)
			if err := logger.Start(); err != nil {
				t.Fatal(err)
			}
			log.SetStdLogger(logger.Logger())
			globalCtx = include.Context(context.Background())
			registry := service.FromContext[adapter.ServiceRegistry](globalCtx).(*boxService.Registry)
			const fixtureType = "startup-fixture"
			closes := 0
			boxService.Register(registry, fixtureType, func(_ context.Context, _ log.ContextLogger, tag string, _ struct{}) (adapter.Service, error) {
				return &startupFailureService{Adapter: boxService.NewAdapter(fixtureType, tag), cleanup: func() error {
					closes++
					return test.closeErr
				}}, nil
			})
			instance, cancel, err := create(option.Options{
				Log:         &option.LogOptions{Disabled: true},
				Certificate: &option.CertificateOptions{Store: C.CertificateStoreNone},
				Services:    []option.Service{{Type: fixtureType, Tag: fixtureType, Options: &struct{}{}}},
			}, nil, "")
			if instance != nil || cancel != nil || !errors.Is(err, context.Canceled) || closes != 1 {
				t.Fatalf("create startup failure = %v, cleanup calls = %d", err, closes)
			}
			if test.closeErr == nil {
				if output.Len() != 0 || strings.Contains(err.Error(), "sing-box did not close properly") {
					t.Fatalf("clean startup rollback reported a failure: %v, log = %q", err, output.String())
				}
			} else if !errors.Is(err, test.closeErr) || !strings.Contains(output.String(), `runtime cleanup snapshot: {"schema":"runtime-cleanup-v1"`) {
				t.Fatalf("startup cleanup result or diagnostic was lost: %v, log = %q", err, output.String())
			}
		})
	}
}

func TestRunSignalCloseControlsRestartAndError(t *testing.T) {
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		for _, fail := range []bool{false, true} {
			signals := make(chan os.Signal, 1)
			signals <- sig
			canceled, closes, checks := false, 0, 0
			closeErr := errors.New("runtime cleanup incomplete")
			candidate := &runConfiguration{}
			reload, err := runUntilSignal(signals, func() (*runConfiguration, error) { checks++; return candidate, nil }, func() { canceled = true }, func() error {
				closes++
				if fail {
					return closeErr
				}
				return nil
			}, func() any { return map[string]any{"done": false} })
			if !canceled || closes != 1 {
				t.Fatal("signal did not cancel and close exactly once")
			}
			if fail && (!errors.Is(err, closeErr) || reload != nil) {
				t.Fatalf("failed close restarted or was swallowed: %v", err)
			}
			if !fail && (err != nil || (sig == syscall.SIGHUP && reload != candidate) || (sig != syscall.SIGHUP && reload != nil)) {
				t.Fatalf("successful close: replacement returned=%v err=%v", reload != nil, err)
			}
			if checks != map[bool]int{true: 1, false: 0}[sig == syscall.SIGHUP] {
				t.Fatal("reload validation bypassed")
			}
		}
	}
}

func TestRunSignalInvalidReloadKeepsCurrentOwner(t *testing.T) {
	signals := make(chan os.Signal, 2)
	signals <- syscall.SIGHUP
	signals <- syscall.SIGTERM
	checks, closes := 0, 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reload, err := runUntilSignal(signals, func() (*runConfiguration, error) {
		checks++
		return nil, errors.New("invalid configuration")
	}, cancel, func() error { closes++; return nil }, func() any { return nil })
	if err != nil || reload != nil || checks != 1 || closes != 1 || ctx.Err() == nil || len(signals) != 0 {
		t.Fatal("invalid reload changed current owner")
	}
}

func TestRunSignalKeepsValidatedConfigurationFile(t *testing.T) {
	oldContext, oldPaths, oldDirectories := globalCtx, configPaths, configDirectories
	t.Cleanup(func() { globalCtx, configPaths, configDirectories = oldContext, oldPaths, oldDirectories })
	globalCtx = include.Context(context.Background())
	registry := service.FromContext[adapter.ServiceRegistry](globalCtx).(*boxService.Registry)
	type fixtureOptions struct {
		Value *string `json:"value"`
	}
	const fixtureType = "reload-fixture"
	checks := 0
	boxService.Register(registry, fixtureType, func(_ context.Context, _ log.ContextLogger, tag string, options fixtureOptions) (adapter.Service, error) {
		checks++
		*options.Value = "constructor default"
		return &startupFailureService{Adapter: boxService.NewAdapter(fixtureType, tag)}, nil
	})
	path := filepath.Join(t.TempDir(), "config.json")
	configPaths, configDirectories = []string{path}, nil
	const accepted = `{"log":{"disabled":true},"certificate":{"store":"none"},"services":[{"type":"reload-fixture","value":"validated"}]}`
	const original = "# reload fixture\n" + accepted + "\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	const changed = `{"log":{"level":"debug"}}`
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGHUP
	reload, err := runUntilSignal(signals, prepareReload, func() {}, func() error {
		return os.WriteFile(path, []byte(changed), 0o600)
	}, func() any { return nil })
	if err != nil || reload == nil {
		t.Fatalf("prepare replacement: %v", err)
	}
	if checks != 1 || string(reload.options.RawMessage) != accepted ||
		*reload.options.Services[0].Options.(*fixtureOptions).Value != "validated" {
		t.Fatal("replacement did not keep the validated source and isolated options")
	}
	if reload.persistenceMode != "exact_configuration_file" || reload.persist == nil {
		t.Fatal("replacement lost its exact configuration source")
	}
	identity := box.RuntimeIdentity{Incarnation: "replacement"}
	if err := reload.persist(identity, []byte(accepted)); err == nil ||
		!strings.Contains(err.Error(), "source changed outside its owner") {
		t.Fatalf("persistence accepted a changed source: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != changed {
		t.Fatalf("persistence overwrote the external change: %q, %v", content, err)
	}
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reload.persist(identity, []byte(accepted)); err != nil {
		t.Fatalf("persistence did not retain the original bytes: %v", err)
	}
}

func TestPrepareReloadReadsStandardInputAndMergedSources(t *testing.T) {
	oldContext, oldPaths, oldDirectories, oldStdin := globalCtx, configPaths, configDirectories, os.Stdin
	t.Cleanup(func() {
		globalCtx, configPaths, configDirectories, os.Stdin = oldContext, oldPaths, oldDirectories, oldStdin
	})
	globalCtx = include.Context(context.Background())
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"log":{"disabled":true},"certificate":{"store":"none"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	os.Stdin = stdin
	configPaths, configDirectories = []string{"stdin"}, nil
	reload, err := prepareReload()
	if err != nil || reload.persist == nil || reload.persistenceMode != "app_authoritative_regeneration" || !reload.options.Log.Disabled {
		t.Fatalf("stdin replacement lost its configuration or owner: %v", err)
	}
	if reload, err := prepareReload(); err == nil || reload != nil {
		t.Fatal("exhausted stdin prepared another replacement")
	}

	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "extra.json"), []byte(`{"log":{"level":"debug"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	configPaths, configDirectories = nil, []string{filepath.Dir(path)}
	reload, err = prepareReload()
	if err != nil || reload.persist != nil || reload.persistenceMode != "" || !reload.options.Log.Disabled || reload.options.Log.Level != "debug" {
		t.Fatalf("directory replacement lost merged options or was bound to a source file: %v", err)
	}
}

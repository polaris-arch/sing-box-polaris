package daemon

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	boxCertificate "github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing/service"
)

type failingTransientService struct {
	startErr error
	onStart  func()
	closeErr error
}

func (s *failingTransientService) Type() string { return "test-failing-close" }
func (s *failingTransientService) Tag() string  { return "probe" }
func (s *failingTransientService) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(func() error { return s.closeErr })
	case adapter.StartStateStart:
		if s.onStart != nil {
			s.onStart()
		}
		return s.startErr
	}
	return nil
}

func TestStrictTransientEarlyStartCleanupFailureBecomesSticky(t *testing.T) {
	t.Chdir(t.TempDir())
	dnsRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsRegistry)
	ctx := box.Context(context.Background(), inbound.NewRegistry(), outbound.NewRegistry(), endpoint.NewRegistry(), dnsRegistry, boxService.NewRegistry(), boxCertificate.NewRegistry())
	registry := service.FromContext[adapter.ServiceRegistry](ctx).(*boxService.Registry)
	startFailure := errors.New("synthetic transient service start failed")
	closeFailure := errors.New("synthetic transient service close failed")
	boxService.Register[struct{}](registry, "test-failing-close", func(context.Context, log.ContextLogger, string, struct{}) (adapter.Service, error) {
		return &failingTransientService{startErr: startFailure, closeErr: closeFailure}, nil
	})
	host := NewStartedService(ServiceOptions{Context: ctx, StrictCleanup: true, KeepDefaultLogger: true})
	defer host.Close()
	err := host.StartOrReloadService(context.Background(), `{"services":[{"type":"test-failing-close","tag":"probe"}]}`, &OverrideOptions{})
	if !errors.Is(err, startFailure) || !errors.Is(err, closeFailure) {
		t.Fatalf("failed start did not propagate both original errors: %v", err)
	}
	for range 2 {
		if err := host.CloseService(); !errors.Is(err, closeFailure) {
			t.Fatalf("repeated close cleared real cleanup failure: %v", err)
		}
	}
	if err := host.StartOrReloadService(context.Background(), `{}`, &OverrideOptions{}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("late start after CloseService = %v, want terminal ErrClosed", err)
	}
}

func TestStrictTransientCloseIsTerminalBeforeStart(t *testing.T) {
	service := NewStartedService(ServiceOptions{Context: context.Background(), StrictCleanup: true})
	defer service.Close()
	if err := service.CloseService(); err != nil {
		t.Fatal(err)
	}
	if err := service.StartOrReloadService(context.Background(), `{}`, &OverrideOptions{}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("late start after close = %v, want ErrClosed", err)
	}
}

func TestStrictTransientCleanupFailureStaysStickyAfterIdle(t *testing.T) {
	service := NewStartedService(ServiceOptions{Context: context.Background(), StrictCleanup: true})
	defer service.Close()
	failed := errors.New("synthetic endpoint close failure")
	service.cleanupErr = failed
	if err := service.StartOrReloadService(context.Background(), `{}`, &OverrideOptions{}); !errors.Is(err, failed) {
		t.Fatalf("start after cleanup failure = %v", err)
	}
	for range 2 {
		if err := service.CloseService(); !errors.Is(err, failed) {
			t.Fatalf("repeated close cleared cleanup failure: %v", err)
		}
	}
}

func TestInterruptedStartReportsCancellationWithoutStartupReceipt(t *testing.T) {
	for _, interrupt := range []string{"close", "rejected replacement"} {
		t.Run(interrupt, func(t *testing.T) {
			host, _ := retirementPureHost(t)
			registry := service.FromContext[adapter.ServiceRegistry](host.ctx).(*boxService.Registry)
			entered := make(chan struct{})
			boxService.Register[struct{}](registry, "test-failing-close", func(ctx context.Context, _ log.ContextLogger, _ string, _ struct{}) (adapter.Service, error) {
				return &failingTransientService{onStart: func() {
					close(entered)
					<-ctx.Done()
				}}, nil
			})
			started := make(chan error, 1)
			go func() {
				payload, err := host.StartOrReloadServiceWithTailscaleStartup(t.Context(), `{"services":[{"type":"test-failing-close","tag":"probe"}]}`, nil, nil)
				if payload != "" {
					t.Error("interrupted start returned a startup receipt")
				}
				started <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("service did not enter startup")
			}
			if interrupt == "close" {
				if err := host.CloseService(); err != nil {
					t.Fatal(err)
				}
			} else {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if err := host.StartOrReloadServiceWithBeforeStart(ctx, `{}`, nil, func() {
					t.Error("rejected successor started")
				}); !errors.Is(err, context.Canceled) {
					t.Fatalf("rejected successor returned %v", err)
				}
			}
			if err := admissionAwait(t, started); !errors.Is(err, context.Canceled) {
				t.Fatalf("interrupted start returned %v", err)
			}
			if state := host.serviceStatusSnapshot().Status; state != ServiceStatus_IDLE || host.Instance() != nil {
				t.Fatalf("interrupted start left service in %v", state)
			}
		})
	}
}

func TestStrictFinalCloseObservesSameWorkerWithinBudget(t *testing.T) {
	for _, name := range []string{"immediate", "settles in budget", "stays pending"} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			dnsRegistry := dns.NewTransportRegistry()
			local.RegisterTransport(dnsRegistry)
			outboundRegistry := outbound.NewRegistry()
			direct.RegisterOutbound(outboundRegistry)
			ctx := box.Context(context.Background(), inbound.NewRegistry(), outboundRegistry, endpoint.NewRegistry(), dnsRegistry, boxService.NewRegistry(), boxCertificate.NewRegistry())
			budget := C.StopTimeout + 4*time.Second
			if name == "stays pending" {
				budget = C.StopTimeout + time.Second
			}
			host := NewStartedService(ServiceOptions{Context: ctx, KeepDefaultLogger: true, StrictCleanup: true, FinalCleanupBudget: budget})
			defer host.Close()
			const config = `{"dns":{"servers":[{"type":"local","tag":"system"}]}}`
			if err := host.StartOrReloadService(context.Background(), config, &OverrideOptions{}); err != nil {
				t.Fatal(err)
			}
			original := host.Instance()
			if name == "immediate" {
				startTime := time.Now()
				if err := host.CloseService(); err != nil {
					t.Fatal(err)
				}
				elapsed := time.Since(startTime)
				if elapsed >= C.StopTimeout {
					t.Fatalf("clean close took %v", elapsed)
				}
				t.Logf("clean close: %v", elapsed)
				return
			}

			snapshot, err := original.Box().AcquireReferenceSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			releaseLease := snapshot.Lease.Release
			t.Cleanup(func() {
				if releaseLease != nil {
					releaseLease()
				}
			})
			first := make(chan error, 1)
			startTime := time.Now()
			go func() { first <- host.CloseService() }()

			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			guard := time.NewTimer(2 * budget)
			defer guard.Stop()
			for original.Box().RuntimeCleanupSnapshot().Phase == 0 {
				select {
				case <-tick.C:
				case <-guard.C:
					t.Fatal("original cleanup worker never started")
				}
			}
			initial := original.Box().CloseWithResult()
			if initial == nil || !strings.Contains(initial.Error(), "observation deadline exceeded") || original.Box().RuntimeCleanupSnapshot().Done {
				t.Fatalf("initial cleanup did not time out while worker was pending: %v", initial)
			}

			second := make(chan error, 1)
			reload := make(chan error, 1)
			go func() { second <- host.CloseService() }()
			go func() { reload <- host.StartOrReloadService(context.Background(), config, &OverrideOptions{}) }()
			wait := func(result <-chan error) error {
				t.Helper()
				select {
				case err := <-result:
					return err
				case <-guard.C:
					t.Fatal("final CloseService or concurrent reload did not return")
					return nil
				}
			}
			shouldSucceed := name == "settles in budget"
			if shouldSucceed {
				releaseLease()
				releaseLease = nil
			}
			firstResult := wait(first)
			elapsed := time.Since(startTime)
			secondResult := wait(second)
			if shouldSucceed {
				if firstResult != nil || secondResult != nil {
					t.Fatalf("same worker completed in time: first=%v, second=%v", firstResult, secondResult)
				}
			} else {
				if firstResult != initial || secondResult != initial || elapsed < budget {
					t.Fatalf("bound mismatch after %v: first=%v, second=%v, initial=%v", elapsed, firstResult, secondResult, initial)
				}
				releaseLease()
				releaseLease = nil
			}
			for !original.Box().RuntimeCleanupSnapshot().Done {
				select {
				case <-tick.C:
				case <-guard.C:
					t.Fatal("original worker did not finish after lease release")
				}
			}
			if result := original.Box().RuntimeCleanupSnapshot(); result.Failed {
				t.Fatalf("worker failed after lease release: %+v", result)
			}
			if err := wait(reload); !errors.Is(err, os.ErrClosed) || host.Instance() != nil {
				t.Fatalf("concurrent reload admitted a new instance: %v", err)
			}
			if repeated := host.CloseService(); repeated != firstResult {
				t.Fatalf("settled worker changed the already reported Stop result: %v", repeated)
			}
			run := original.tailscaleRetirement
			run.access.Lock()
			retirementConfirmed := run.final != nil && run.directoryFinal != nil && run.originalCloseSucceeded == shouldSucceed
			run.access.Unlock()
			if !retirementConfirmed {
				t.Fatal("retirement froze the wrong close result")
			}
			t.Logf("original stop took %v and returned %v", elapsed, firstResult)
		})
	}
}

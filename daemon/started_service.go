package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"runtime"
	runtimeDebug "runtime/debug"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/networkquality"
	"github.com/sagernet/sing-box/common/stun"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/experimental/locale"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/service/oomkiller"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/memory"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"

	"github.com/gofrs/uuid/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

const APIVersion = 5

const (
	urlTestPushMinInterval = 250 * time.Millisecond
	notificationQueueSize  = 16
)

var _ StartedServiceServer = (*StartedService)(nil)

type StartedService struct {
	UnimplementedRuntimeConfigServiceServer
	ctx context.Context
	// platform adapter.PlatformInterface
	handler           PlatformHandler
	keepDefaultLogger bool
	debug             bool
	oomKillerEnabled  bool
	oomKillerDisabled bool
	oomMemoryLimit    uint64
	// workingDirectory string
	// tempDirectory    string
	// userID           int
	// groupID          int
	// systemProxyEnabled      bool
	lifecycleAccess           sync.Mutex
	serviceAccess             sync.RWMutex
	closed                    bool
	strictCleanup             bool
	finalCleanupBudget        time.Duration
	shutdownRequested         bool
	cleanupErr                error                     // protected by lifecycleAccess; sticky for strict hosts
	tailscaleRetirementAccess sync.Mutex                // registry only; no native callbacks under this guard
	tailscaleRetirementRuns   []*tailscaleRetirementRun // immutable original births; registry guard
	tailscaleReservedRuns     int                       // unclassified opt-in births; registry guard
	tailscaleScopedExitAccess sync.Mutex
	tailscaleScopedExitDone   <-chan struct{}
	tailscaleScopedExitResult func() error
	startInterrupted          bool
	serviceStatus             *ServiceStatus
	serviceStatusSubscriber   *observable.Subscriber[*ServiceStatus]
	serviceStatusObserver     *observable.Observer[*ServiceStatus]
	logAccess                 sync.RWMutex
	logLines                  logRing
	logSubscriber             *observable.Subscriber[*log.Entry]
	logObserver               *observable.Observer[*log.Entry]
	instance                  *Instance
	widgetTraffic             *widgetTraffic
	startedAt                 time.Time
	urlTestSubscriber         *observable.Subscriber[struct{}]
	urlTestObserver           *observable.Observer[struct{}]
	clashModeSubscriber       *observable.Subscriber[struct{}]
	clashModeObserver         *observable.Observer[struct{}]
	notificationSubscriber    *observable.Subscriber[*NotificationEvent]
	notificationObserver      *observable.Observer[*NotificationEvent]
}

type ServiceOptions struct {
	Context context.Context
	// Platform           adapter.PlatformInterface
	Handler           PlatformHandler
	KeepDefaultLogger bool
	StrictCleanup     bool
	Debug             bool
	LogMaxLines       int
	OOMKillerEnabled  bool
	OOMKillerDisabled bool
	OOMMemoryLimit    uint64
	// WorkingDirectory   string
	// TempDirectory      string
	// UserID             int
	// GroupID            int
	// SystemProxyEnabled bool

	// FinalCleanupBudget bounds confirmation on final strict CloseService,
	// measured from entry and including the initial cleanup wait.
	FinalCleanupBudget time.Duration
	WidgetTraffic      bool
}

func NewStartedService(options ServiceOptions) *StartedService {
	s := &StartedService{
		ctx: options.Context,
		// platform:                options.Platform,
		handler:           options.Handler,
		keepDefaultLogger: options.KeepDefaultLogger,
		strictCleanup:     options.StrictCleanup,
		debug:             options.Debug,
		logLines:          logRing{maxLines: options.LogMaxLines},
		oomKillerEnabled:  options.OOMKillerEnabled,
		oomKillerDisabled: options.OOMKillerDisabled,
		oomMemoryLimit:    options.OOMMemoryLimit,
		// workingDirectory: options.WorkingDirectory,
		// tempDirectory:    options.TempDirectory,
		// userID:           options.UserID,
		// groupID:          options.GroupID,
		// systemProxyEnabled:      options.SystemProxyEnabled,
		serviceStatus:           &ServiceStatus{Status: ServiceStatus_IDLE},
		serviceStatusSubscriber: observable.NewSubscriber[*ServiceStatus](4),
		logSubscriber:           observable.NewSubscriber[*log.Entry](128),
		urlTestSubscriber:       observable.NewSubscriber[struct{}](1),
		clashModeSubscriber:     observable.NewSubscriber[struct{}](1),
		notificationSubscriber:  observable.NewSubscriber[*NotificationEvent](notificationQueueSize),

		finalCleanupBudget: options.FinalCleanupBudget,
	}
	s.serviceStatusObserver = observable.NewObserver(s.serviceStatusSubscriber, 2)
	s.logObserver = observable.NewObserver(s.logSubscriber, 64)
	s.urlTestObserver = observable.NewObserver(s.urlTestSubscriber, 1)
	s.clashModeObserver = observable.NewObserver(s.clashModeSubscriber, 1)
	s.notificationObserver = observable.NewObserver(s.notificationSubscriber, notificationQueueSize)
	if options.WidgetTraffic {
		s.widgetTraffic = new(widgetTraffic)
	}
	return s
}

func (s *StartedService) SetOOMKillerOptions(enabled bool, killerDisabled bool, memoryLimit uint64) {
	s.serviceAccess.Lock()
	defer s.serviceAccess.Unlock()
	s.oomKillerEnabled = enabled
	s.oomKillerDisabled = killerDisabled
	s.oomMemoryLimit = memoryLimit
}

func (s *StartedService) GetVersion(ctx context.Context, empty *emptypb.Empty) (*Version, error) {
	return &Version{
		Version:    C.Version,
		ApiVersion: APIVersion,
	}, nil
}

func (s *StartedService) resetLogs() {
	s.logAccess.Lock()
	s.logLines.reset()
	s.logAccess.Unlock()
	s.logSubscriber.Emit(nil)
}

func (s *StartedService) updateStatus(newStatus ServiceStatus_Type) {
	statusObject := &ServiceStatus{Status: newStatus}
	s.serviceStatusSubscriber.Emit(statusObject)
	s.serviceStatus = statusObject
}

func (s *StartedService) updateStatusError(err error) {
	statusObject := &ServiceStatus{Status: ServiceStatus_FATAL, ErrorMessage: err.Error()}
	s.serviceStatusSubscriber.Emit(statusObject)
	s.serviceStatus = statusObject
}

func (s *StartedService) interruptStart() {
	s.serviceAccess.Lock()
	if s.serviceStatus.Status == ServiceStatus_STARTING && s.instance != nil {
		s.startInterrupted = true
		s.instance.cancel()
	}
	s.serviceAccess.Unlock()
}

// waitForStarted is an admission wait, not an instance lifetime reservation.
func (s *StartedService) waitForStarted(ctx context.Context) error {
	s.serviceAccess.RLock()
	currentStatus := s.serviceStatus.Status
	s.serviceAccess.RUnlock()
	switch currentStatus {
	case ServiceStatus_STARTED:
		return nil
	case ServiceStatus_STARTING:
	default:
		return os.ErrInvalid
	}
	return s.waitForStartedAfterStarting(ctx)
}

func (s *StartedService) waitForStartedAfterStarting(ctx context.Context) error {
	subscription, done, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.serviceStatusObserver.UnSubscribe(subscription)
	for {
		// Subscribe before rechecking: STARTED may already have been emitted
		// and drained between the first snapshot and subscription. Notifications
		// are wakeups only; queued older status values cannot admit stale state.
		s.serviceAccess.RLock()
		current := s.serviceStatus
		s.serviceAccess.RUnlock()
		switch current.Status {
		case ServiceStatus_STARTED:
			return nil
		case ServiceStatus_FATAL:
			return status.Error(codes.FailedPrecondition, current.ErrorMessage)
		case ServiceStatus_IDLE, ServiceStatus_STOPPING:
			return os.ErrInvalid
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-subscription:
		case <-done:
			return os.ErrClosed
		}
	}
}

// startedInstance captures status and pointer in one lock epoch after the wait.
// Once returned, it is never retargeted to another run. The pointer keeps the Go
// object alive, not its sockets: normal stop cancellation and resource-specific
// admission/close contracts still apply. No lock is held across caller I/O.
func (s *StartedService) startedInstance(ctx context.Context) (*Instance, error) {
	if err := s.waitForStarted(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readStartedInstance()
}

func (s *StartedService) readStartedInstance() (*Instance, error) {
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	if s.serviceStatus == nil || s.serviceStatus.Status != ServiceStatus_STARTED || s.instance == nil || s.instance.closeStarted.Load() {
		return nil, status.Error(codes.Unavailable, "no active instance")
	}
	return s.instance, nil
}

func (s *StartedService) serviceStatusSnapshot() *ServiceStatus {
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	// Status messages are immutable after publication under serviceAccess.
	return s.serviceStatus
}

func (s *StartedService) followInstance(ctx context.Context, run func(ctx context.Context, instance *Instance) error) error {
	statusSubscription, statusDone, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.serviceStatusObserver.UnSubscribe(statusSubscription)
	for {
		s.serviceAccess.RLock()
		instance := s.instance
		if s.serviceStatus.Status != ServiceStatus_STARTED {
			instance = nil
		}
		s.serviceAccess.RUnlock()
		snapshot, changed, release, snapshotErr := instance.runtimeSnapshot()
		if snapshotErr != nil {
			return snapshotErr
		}
		runCtx, cancel := context.WithCancel(ctx)
		runCtx = snapshot.runtimeOperationContext(runCtx)
		runResult := make(chan error, 1)
		go func() { runResult <- run(runCtx, snapshot) }()
		var result error
		finished, terminal := false, false
		select {
		case <-statusSubscription:
		case <-changed:
		case result = <-runResult:
			finished, terminal = true, true
		case <-ctx.Done():
			result, terminal = ctx.Err(), true
		case <-s.ctx.Done():
			result, terminal = s.ctx.Err(), true
		case <-statusDone:
			terminal = true
		}
		cancel()
		if !finished {
			<-runResult
		}
		// run must join its provider work before returning; only then may the
		// immutable view's resource closure retire.
		release()
		if terminal {
			return result
		}
	}
}

// closeInstance runs under lifecycleAccess. Strict hosts retain any
// ambiguous cleanup result; an IDLE status or a second close cannot clear it.
func (s *StartedService) closeInstance(instance *Instance, cleanupDeadline time.Time) error {
	var err error
	if s.strictCleanup {
		err = instance.closeWithResult(cleanupDeadline)
		if err != nil && s.cleanupErr == nil {
			s.cleanupErr = err
		}
	} else {
		err = instance.Close()
	}
	s.retireWidgetTraffic(instance)
	return err
}

func (s *StartedService) StartOrReloadService(ctx context.Context, profileContent string, options *OverrideOptions) error {
	return s.StartOrReloadServiceWithBeforeStart(ctx, profileContent, options, nil)
}

// StartOrReloadServiceWithBeforeStart runs the caller's snapshot preparation
// under the same lifecycle lock as the terminal check. A closed old host must
// never write shared configuration after its CloseService acknowledged.
func (s *StartedService) StartOrReloadServiceWithBeforeStart(ctx context.Context, profileContent string, options *OverrideOptions, beforeStart func()) error {
	return s.startOrReloadService(ctx, profileContent, options, beforeStart, nil)
}

// StartOrReloadServiceWithTailscaleStartup takes the startup census before
// another management listener can replace this exact successfully started Box.
func (s *StartedService) StartOrReloadServiceWithTailscaleStartup(ctx context.Context, profileContent string, options *OverrideOptions, beforeStart func()) (string, error) {
	var startup string
	err := s.startOrReloadService(ctx, profileContent, options, beforeStart, &startup)
	return startup, err
}

func (s *StartedService) startOrReloadService(ctx context.Context, profileContent string, options *OverrideOptions, beforeStart func(), startup *string) error {
	s.interruptStart()
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	s.serviceAccess.Lock()
	if s.closed || (s.strictCleanup && s.shutdownRequested) {
		s.serviceAccess.Unlock()
		return os.ErrClosed
	}
	if s.strictCleanup && s.cleanupErr != nil {
		s.serviceAccess.Unlock()
		return s.cleanupErr
	}
	s.serviceAccess.Unlock()
	// Existing STARTING interruption above is preserved. For a stable STARTED
	// service, predictable admission failures must not stop the old runtime.
	prepared, err := s.prepareInstance(ctx, profileContent, options)
	if err != nil {
		// Preserve failed first-start diagnostics without overwriting the
		// snapshot or status of a runtime that survived a rejected reload.
		s.serviceAccess.Lock()
		if s.closed || (s.strictCleanup && s.shutdownRequested) {
			s.serviceAccess.Unlock()
			return os.ErrClosed
		}
		initialStart := s.instance == nil
		s.serviceAccess.Unlock()
		if initialStart {
			if beforeStart != nil {
				beforeStart()
			}
			s.serviceAccess.Lock()
			s.updateStatusError(err)
			s.serviceAccess.Unlock()
		}
		return err
	}
	if startup != nil {
		count := 1 // the original whole-configuration parent
		if prepared.runtimeGraph {
			count += len(tailscaleRetirementTags(prepared.options.Endpoints))
		}
		reservation, err := s.reserveTailscaleStartupRuns(count)
		if err != nil {
			return err
		}
		prepared.startupReservation = reservation
		defer reservation.releaseUnused()
	} else if err := s.admitTailscaleRetirementRun(); err != nil {
		return err
	}
	if err := s.prepareReloadAdmission(ctx, prepared, beforeStart, s.prepareManagedDirectories); err != nil {
		return err
	}
	defer prepared.abortDirectories()
	s.serviceAccess.Lock()
	if s.closed || (s.strictCleanup && s.shutdownRequested) {
		s.serviceAccess.Unlock()
		return os.ErrClosed
	}
	oldInstance := s.instance
	if oldInstance != nil {
		s.detachInstanceLocked()
		s.updateStatus(ServiceStatus_STOPPING)
		s.serviceAccess.Unlock()
		oomRecorder := service.FromContext[*oomkiller.Recorder](s.ctx)
		if oomRecorder != nil {
			oomRecorder.BeginReload()
			defer oomRecorder.EndReload()
		}
		closeErr := s.closeInstance(oldInstance, time.Time{})
		runtimeDebug.FreeOSMemory()
		if s.strictCleanup && closeErr != nil {
			s.serviceAccess.Lock()
			s.updateStatusError(closeErr)
			s.serviceAccess.Unlock()
			return closeErr
		}
		s.serviceAccess.Lock()
	}
	s.startInterrupted = false
	s.updateStatus(ServiceStatus_STARTING)
	if oldInstance == nil {
		s.resetLogs()
	}
	s.serviceAccess.Unlock()
	instance, err := s.newPreparedInstance(prepared, oldInstance != nil)
	if err != nil {
		s.serviceAccess.Lock()
		s.updateStatusError(err)
		s.serviceAccess.Unlock()
		return E.Cause(err, "construct service instance")
	}
	instance.urlTestHistoryStorage.AddUpdateHook(s.urlTestSubscriber)
	if instance.clashMode != nil {
		instance.clashMode.AddUpdateHook(s.clashModeSubscriber)
	}
	s.serviceAccess.Lock()
	s.instance = instance
	s.serviceAccess.Unlock()
	err = instance.Start()
	s.serviceAccess.Lock()
	if s.startInterrupted {
		s.startInterrupted = false
		s.detachInstanceLocked()
		s.updateStatus(ServiceStatus_STOPPING)
		s.serviceAccess.Unlock()
		if err := s.finishStop(instance, time.Time{}); err != nil {
			return err
		}
		return context.Canceled
	}
	if err != nil {
		s.detachInstanceLocked()
		s.updateStatusError(err)
		s.serviceAccess.Unlock()
		closeErr := s.closeInstance(instance, time.Time{})
		runtimeDebug.FreeOSMemory()
		if s.strictCleanup && closeErr != nil {
			return E.Append(E.Cause(err, "start service instance"), closeErr, func(closeErr error) error {
				return E.Cause(closeErr, "cleanup after failed start")
			})
		}
		return E.Cause(err, "start service instance")
	}
	s.startedAt = time.Now()
	cohort := instance.tailscaleRetirement.sealStartup(startup != nil)
	if startup != nil {
		*startup = cohort
	}
	s.updateStatus(ServiceStatus_STARTED)
	s.serviceAccess.Unlock()
	runtimeDebug.FreeOSMemory()
	return nil
}

func (s *StartedService) Close() {
	s.serviceAccess.Lock()
	s.closed = true
	s.serviceAccess.Unlock()
	s.serviceStatusSubscriber.Close()
	s.logSubscriber.Close()
	s.urlTestSubscriber.Close()
	s.clashModeSubscriber.Close()
	s.notificationSubscriber.Close()
}

func (s *StartedService) CloseService() error {
	var cleanupDeadline time.Time
	if s.strictCleanup {
		if s.finalCleanupBudget > 0 {
			cleanupDeadline = time.Now().Add(s.finalCleanupBudget)
		}
		// Close may beat Start into the Go lifecycle lock. Mark the host terminal
		// first so a late Start cannot initialize it after Close returned.
		s.serviceAccess.Lock()
		s.shutdownRequested = true
		s.serviceAccess.Unlock()
	}
	s.interruptStart()
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	s.serviceAccess.Lock()
	instance := s.instance
	if instance == nil && s.serviceStatus.Status != ServiceStatus_STARTING && s.serviceStatus.Status != ServiceStatus_STARTED {
		s.serviceAccess.Unlock()
		if s.strictCleanup {
			return s.cleanupErr
		}
		return nil
	}
	s.detachInstanceLocked()
	s.updateStatus(ServiceStatus_STOPPING)
	s.serviceAccess.Unlock()
	return s.finishStop(instance, cleanupDeadline)
}

// The lifecycle owner has detached the instance. A rejected successor may
// never start, so the interrupted owner must complete the stop itself.
func (s *StartedService) finishStop(instance *Instance, cleanupDeadline time.Time) error {
	if instance != nil {
		_ = s.closeInstance(instance, cleanupDeadline)
	}
	s.serviceAccess.Lock()
	s.startedAt = time.Time{}
	s.updateStatus(ServiceStatus_IDLE)
	s.serviceAccess.Unlock()
	runtimeDebug.FreeOSMemory()
	if s.strictCleanup {
		return s.cleanupErr
	}
	return nil
}

func (s *StartedService) SetError(err error) {
	s.serviceAccess.Lock()
	s.updateStatusError(err)
	s.serviceAccess.Unlock()
	s.WriteMessage(log.LevelError, err.Error())
}

func (s *StartedService) SubscribeServiceStatus(empty *emptypb.Empty, server grpc.ServerStreamingServer[ServiceStatus]) error {
	subscription, done, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.serviceStatusObserver.UnSubscribe(subscription)
	err = server.Send(s.serviceStatusSnapshot())
	if err != nil {
		return err
	}
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-server.Context().Done():
			return server.Context().Err()
		case <-subscription:
			// Coalesce notifications to the current protected snapshot, so an
			// older queued event cannot follow a newer initial snapshot.
			err = server.Send(s.serviceStatusSnapshot())
			if err != nil {
				return err
			}
		case <-done:
			return nil
		}
	}
}

func (s *StartedService) SubscribeLog(empty *emptypb.Empty, server grpc.ServerStreamingServer[Log]) error {
	s.logAccess.Lock()
	savedLines := s.logLines.array()
	subscription, done, err := s.logObserver.Subscribe()
	s.logAccess.Unlock()
	if err != nil {
		return err
	}
	defer s.logObserver.UnSubscribe(subscription)
	err = server.Send(&Log{
		Messages: common.Map(savedLines, func(it *log.Entry) *Log_Message {
			return &Log_Message{
				Level:   LogLevel(it.Level),
				Message: it.Message,
			}
		}),
		Reset_: true,
	})
	if err != nil {
		return err
	}
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-server.Context().Done():
			return server.Context().Err()
		case message := <-subscription:
			var rawMessage Log
			if message == nil {
				rawMessage.Reset_ = true
			} else {
				rawMessage.Messages = append(rawMessage.Messages, &Log_Message{
					Level:   LogLevel(message.Level),
					Message: message.Message,
				})
			}
		fetch:
			for {
				select {
				case message = <-subscription:
					if message == nil {
						rawMessage.Messages = nil
						rawMessage.Reset_ = true
					} else {
						rawMessage.Messages = append(rawMessage.Messages, &Log_Message{
							Level:   LogLevel(message.Level),
							Message: message.Message,
						})
					}
				default:
					break fetch
				}
			}
			err = server.Send(&rawMessage)
			if err != nil {
				return err
			}
		case <-done:
			return nil
		}
	}
}

func (s *StartedService) GetDefaultLogLevel(ctx context.Context, empty *emptypb.Empty) (*DefaultLogLevel, error) {
	s.serviceAccess.RLock()
	boxService := s.instance
	s.serviceAccess.RUnlock()
	if boxService == nil {
		return nil, os.ErrInvalid
	}
	return &DefaultLogLevel{Level: LogLevel(boxService.logFactory.Level())}, nil
}

func (s *StartedService) ClearLogs(ctx context.Context, empty *emptypb.Empty) (*emptypb.Empty, error) {
	s.resetLogs()
	return &emptypb.Empty{}, nil
}

func (s *StartedService) SubscribeStatus(request *SubscribeStatusRequest, server grpc.ServerStreamingServer[Status]) error {
	interval := time.Duration(request.Interval)
	if interval <= 0 {
		interval = time.Second // Default to 1 second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	status := s.readStatus()
	uploadTotal := status.UplinkTotal
	downloadTotal := status.DownlinkTotal
	for {
		err := server.Send(status)
		if err != nil {
			return err
		}
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-server.Context().Done():
			return server.Context().Err()
		case <-ticker.C:
		}
		status = s.readStatus()
		upload := status.UplinkTotal - uploadTotal
		download := status.DownlinkTotal - downloadTotal
		uploadTotal = status.UplinkTotal
		downloadTotal = status.DownlinkTotal
		status.Uplink = upload
		status.Downlink = download
	}
}

func (s *StartedService) readStatus() *Status {
	var status Status
	status.Memory = memory.Total()
	status.Goroutines = int32(runtime.NumGoroutine())
	s.serviceAccess.RLock()
	nowService := s.instance
	if nowService != nil && nowService.instance != nil && !nowService.closeStarted.Load() &&
		s.serviceStatus != nil && s.serviceStatus.Status == ServiceStatus_STARTED {
		status.EncryptedDnsState = nowService.instance.EncryptedDNSState()
	}
	s.serviceAccess.RUnlock()
	if nowService != nil && nowService.connectionManager != nil {
		status.ConnectionsOut = int32(nowService.connectionManager.Count())
	}
	if nowService != nil && nowService.trafficManager != nil {
		status.TrafficAvailable = true
		status.UplinkTotal, status.DownlinkTotal = nowService.trafficManager.Total()
		status.ConnectionsIn = int32(nowService.trafficManager.ConnectionsLen())
	}
	return &status
}

func (s *StartedService) SubscribeGroups(empty *emptypb.Empty, server grpc.ServerStreamingServer[Groups]) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	subscription, done, err := s.urlTestObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.urlTestObserver.UnSubscribe(subscription)
	statusSubscription, statusDone, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.serviceStatusObserver.UnSubscribe(statusSubscription)
	var lastSendTime time.Time
	for {
		s.serviceAccess.RLock()
		var groups *Groups
		var graphChanged <-chan struct{}
		if s.serviceStatus.Status == ServiceStatus_STARTED {
			snapshot, changed, release, snapshotErr := s.instance.runtimeSnapshot()
			if snapshotErr != nil {
				s.serviceAccess.RUnlock()
				return snapshotErr
			}
			graphChanged = changed
			groups = s.readGroups(snapshot)
			release()
		} else {
			groups = &Groups{}
		}
		s.serviceAccess.RUnlock()
		err = server.Send(groups)
		if err != nil {
			return err
		}
		lastSendTime = time.Now()
		if stop, waitErr := s.waitRuntimeAPIUpdate(server.Context(), graphChanged, subscription, done, statusSubscription, statusDone); stop {
			return waitErr
		}
		throttleDelay := urlTestPushMinInterval - time.Since(lastSendTime)
		if throttleDelay <= 0 {
			continue
		}
		throttleTimer := time.NewTimer(throttleDelay)
		select {
		case <-throttleTimer.C:
		case <-s.ctx.Done():
			throttleTimer.Stop()
			return s.ctx.Err()
		case <-server.Context().Done():
			throttleTimer.Stop()
			return server.Context().Err()
		case <-done:
			throttleTimer.Stop()
			return nil
		case <-statusDone:
			throttleTimer.Stop()
			return nil
		}
		select {
		case <-subscription:
		default:
		}
		select {
		case <-statusSubscription:
		default:
		}
	}
}

func (s *StartedService) readGroups(boxService *Instance) *Groups {
	historyStorage := boxService.urlTestHistoryStorage
	outboundManager := boxService.outboundManager
	if lease, ok := adapter.RuntimeLeaseFromContext(boxService.ctx); ok {
		outboundManager = lease.View().OutboundManager()
	}
	outbounds := outboundManager.Outbounds()
	var iGroups []adapter.OutboundGroup
	for _, it := range outbounds {
		if group, isGroup := it.(adapter.OutboundGroup); isGroup {
			iGroups = append(iGroups, group)
		}
	}
	var gs Groups
	for _, iGroup := range iGroups {
		var g Group
		g.Tag = iGroup.Tag()
		g.Type = iGroup.Type()
		_, g.Selectable = iGroup.(interface{ SelectOutbound(string) bool })
		if selected := iGroup.Selected(N.NetworkTCP); selected != nil {
			g.Selected = selected.Tag()
		}
		if boxService.cacheFile != nil {
			if isExpand, loaded := boxService.cacheFile.LoadGroupExpand(g.Tag); loaded {
				g.IsExpand = isExpand
			}
		}

		for _, itemTag := range iGroup.All() {
			itemOutbound, isLoaded := outboundManager.Outbound(itemTag)
			if !isLoaded {
				continue
			}

			var item GroupItem
			item.Tag = itemTag
			item.Type = itemOutbound.Type()
			if history := historyStorage.LoadURLTestHistory(group.RealTag(itemOutbound, N.NetworkTCP)); history != nil {
				item.UrlTestTime = history.Time.Unix()
				item.UrlTestDelay = int32(history.Delay)
			}
			g.Items = append(g.Items, &item)
		}
		if len(g.Items) == 0 {
			continue
		}
		gs.Group = append(gs.Group, &g)
	}
	return &gs
}

func (s *StartedService) GetClashModeStatus(ctx context.Context, empty *emptypb.Empty) (*ClashModeStatus, error) {
	s.serviceAccess.RLock()
	if s.serviceStatus.Status != ServiceStatus_STARTED {
		s.serviceAccess.RUnlock()
		return nil, os.ErrInvalid
	}
	clashMode := s.instance.clashMode
	s.serviceAccess.RUnlock()
	if clashMode == nil {
		return nil, status.Error(codes.NotFound, "clash mode not available")
	}
	return &ClashModeStatus{
		ModeList:    clashMode.ModeList(),
		CurrentMode: clashMode.Mode(),
	}, nil
}

func (s *StartedService) SubscribeClashMode(empty *emptypb.Empty, server grpc.ServerStreamingServer[ClashMode]) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	subscription, done, err := s.clashModeObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.clashModeObserver.UnSubscribe(subscription)
	statusSubscription, statusDone, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.serviceStatusObserver.UnSubscribe(statusSubscription)
	for {
		s.serviceAccess.RLock()
		var message *ClashMode
		if s.serviceStatus.Status == ServiceStatus_STARTED {
			clashMode := s.instance.clashMode
			if clashMode == nil {
				s.serviceAccess.RUnlock()
				return status.Error(codes.NotFound, "clash mode not available")
			}
			message = &ClashMode{Mode: clashMode.Mode()}
		} else {
			message = &ClashMode{}
		}
		s.serviceAccess.RUnlock()
		err = server.Send(message)
		if err != nil {
			return err
		}
		select {
		case <-subscription:
		case <-statusSubscription:
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-server.Context().Done():
			return server.Context().Err()
		case <-done:
			return nil
		case <-statusDone:
			return nil
		}
	}
}

func (s *StartedService) SetClashMode(ctx context.Context, request *ClashMode) (*emptypb.Empty, error) {
	s.serviceAccess.RLock()
	if s.serviceStatus.Status != ServiceStatus_STARTED {
		s.serviceAccess.RUnlock()
		return nil, os.ErrInvalid
	}
	clashMode := s.instance.clashMode
	s.serviceAccess.RUnlock()
	if clashMode == nil {
		return nil, status.Error(codes.NotFound, "clash mode not available")
	}
	clashMode.SetMode(request.Mode)
	return &emptypb.Empty{}, nil
}

func (s *StartedService) URLTest(ctx context.Context, request *URLTestRequest) (*emptypb.Empty, error) {
	if request == nil {
		return nil, status.Error(codes.InvalidArgument, "missing URL test request")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.serviceAccess.RLock()
	if s.serviceStatus.Status != ServiceStatus_STARTED {
		s.serviceAccess.RUnlock()
		return nil, os.ErrInvalid
	}
	boxService := s.instance
	s.serviceAccess.RUnlock()
	outboundTag := request.OutboundTag
	// This RPC schedules work owned by the host. Admission and the actual
	// graph/receiver handles are acquired before publication of the goroutine.
	probe, connected, probeErr := boxService.instance.AcquireRuntimeURLTest(boxService.ctx, outboundTag)
	if connected {
		if probeErr != nil {
			return nil, status.Error(codes.FailedPrecondition, probeErr.Error())
		}
		go func() {
			defer probe.Release()
			actual := probe.Outbound()
			if native, ok := actual.(adapter.URLTestGroup); ok {
				// Native requestCheck transfers another continuation to its real
				// worker, including when its waiter returns before raw probes.
				_, _ = native.URLTest(probe.Context())
				return
			}
			if selectedGroup, ok := actual.(adapter.OutboundGroup); ok {
				members := common.FilterNotNil(common.Map(selectedGroup.All(), func(tag string) adapter.Outbound {
					member, _ := probe.OutboundManager().Outbound(tag)
					return member
				}))
				group.URLTestOutboundsEpoch(probe.Context(), probe.OutboundManager(), probe.History(), boxService.logFactory.Logger(), members, "", 0, true, probe.Epoch())
				return
			}
			target, realTag := group.URLTestTarget(actual, N.NetworkTCP)
			if target == nil {
				return
			}
			delay, err := urltest.URLTest(probe.Context(), "", target)
			if probe.Context().Err() != nil || errors.Is(err, urltest.ErrProbeNotRun) {
				return
			}
			var history *adapter.URLTestHistory
			if err == nil {
				history = &adapter.URLTestHistory{Time: time.Now(), Delay: delay}
			}
			if urltest.PublishRuntimeResult(probe.Context(), probe.Epoch(), realTag, history) {
				group.PerformRuntimeUpdateChecks(probe.Context(), probe.Epoch(), realTag)
			}
		}()
		return &emptypb.Empty{}, nil
	}
	outbound, isLoaded := boxService.outboundManager.Outbound(outboundTag)
	if !isLoaded {
		return nil, status.Error(codes.NotFound, "outbound not found: "+outboundTag)
	}
	historyStorage := boxService.urlTestHistoryStorage
	urlTest, isURLTest := outbound.(interface{ CheckOutbounds() })
	outboundGroup, isOutboundGroup := outbound.(adapter.OutboundGroup)
	if isURLTest {
		urlTest.CheckOutbounds()
	} else if isOutboundGroup {
		outbounds := common.FilterNotNil(common.Map(outboundGroup.All(), func(it string) adapter.Outbound {
			itOutbound, _ := boxService.outboundManager.Outbound(it)
			return itOutbound
		}))
		epoch := historyStorage.Epoch()
		probeCtx, stopProbe, err := historyStorage.ProbeContext(boxService.ctx, epoch)
		if err != nil {
			return nil, err
		}
		go func() {
			defer stopProbe()
			group.URLTestOutboundsEpoch(probeCtx, boxService.outboundManager, historyStorage, boxService.logFactory.Logger(), outbounds, "", 0, true, epoch)
		}()
	} else {
		target, realTag := group.URLTestTarget(outbound, N.NetworkTCP)
		if target == nil {
			return nil, status.Error(codes.NotFound, "missing probe target")
		}
		epoch := historyStorage.Epoch()
		probeCtx, cancel, err := historyStorage.ProbeContext(boxService.ctx, epoch)
		if err != nil {
			return nil, err
		}
		go func() {
			defer cancel()
			t, err := urltest.URLTest(probeCtx, "", target)
			if probeCtx.Err() != nil || errors.Is(err, urltest.ErrProbeNotRun) {
				return
			}
			if err != nil {
				historyStorage.DeleteIfCurrent(epoch, realTag)
			} else {
				historyStorage.StoreIfCurrent(epoch, realTag, &adapter.URLTestHistory{Time: time.Now(), Delay: t})
			}
		}()
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) SelectOutbound(ctx context.Context, request *SelectOutboundRequest) (*emptypb.Empty, error) {
	s.serviceAccess.RLock()
	boxService := s.instance
	s.serviceAccess.RUnlock()
	if boxService == nil {
		return nil, os.ErrInvalid
	}
	if values := metadata.ValueFromIncomingContext(ctx, "x-polaris-probe-graph"); len(values) > 0 {
		if len(values) != 1 {
			return nil, status.Error(codes.InvalidArgument, "expected one probe graph")
		}
		graph, valid := adapter.ParseRuntimeRevisionToken(values[0])
		if !valid {
			return nil, status.Error(codes.InvalidArgument, "invalid probe graph")
		}
		manager, supported := boxService.outboundManager.(interface {
			SelectOutboundAtGraphContext(context.Context, adapter.RuntimeRevision, string, string) (bool, error)
		})
		if !supported {
			return nil, status.Error(codes.Unimplemented, "probe graph selection unavailable")
		}
		selected, err := manager.SelectOutboundAtGraphContext(ctx, graph, request.GetGroupTag(), request.GetOutboundTag())
		if errors.Is(err, adapter.ErrProbeGraphChanged) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		if err != nil {
			return nil, status.FromContextError(err).Err()
		}
		if !selected {
			return nil, status.Error(codes.NotFound, "outbound not found in selector: "+request.GetOutboundTag())
		}
		return &emptypb.Empty{}, nil
	}
	outboundGroup, isLoaded := boxService.outboundManager.Outbound(request.GroupTag)
	if !isLoaded {
		return nil, status.Error(codes.NotFound, "selector not found: "+request.GroupTag)
	}
	selector, isSelector := outboundGroup.(interface{ SelectOutbound(string) bool })
	if !isSelector {
		return nil, status.Error(codes.InvalidArgument, "outbound is not a selector: "+request.GroupTag)
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	var selected bool
	if contextual, ok := selector.(interface {
		SelectOutboundContext(context.Context, string) bool
	}); ok {
		selected = contextual.SelectOutboundContext(ctx, request.OutboundTag)
	} else {
		selected = selector.SelectOutbound(request.OutboundTag)
	}
	if !selected {
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		return nil, status.Error(codes.NotFound, "outbound not found in selector: "+request.OutboundTag)
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) SetGroupExpand(ctx context.Context, request *SetGroupExpandRequest) (*emptypb.Empty, error) {
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	if s.serviceStatus.Status != ServiceStatus_STARTED {
		return nil, os.ErrInvalid
	}
	boxService := s.instance
	if boxService.cacheFile != nil {
		err := boxService.cacheFile.StoreGroupExpand(request.GroupTag, request.IsExpand)
		if err != nil {
			return nil, err
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) SubscribeConnections(request *SubscribeConnectionsRequest, server grpc.ServerStreamingServer[ConnectionEvents]) error {
	boxService, err := s.startedInstance(server.Context())
	if err != nil {
		return err
	}

	trafficManager := boxService.trafficManager
	if trafficManager == nil {
		return status.Error(codes.Unimplemented, "connection tracking not available")
	}

	subscription, err := trafficManager.SubscribeEvents()
	if err != nil {
		return err
	}
	defer subscription.Close()

	connectionSnapshots := make(map[uuid.UUID]connectionSnapshot)
	batch := connectionEventBatch{
		server:       server,
		frame:        &ConnectionEvents{Reset_: true},
		subscription: subscription,
		serviceCtx:   s.ctx,
		instance:     boxService,
	}
	web := server.Context().Value(boundedConnectionEventsKey{}) == true
	batchedSnapshot := request.GetBatchFrames()
	if batchedSnapshot {
		batch.frame.SnapshotComplete = proto.Bool(false)
	}
	if web || batchedSnapshot {
		batch.limit = connectionEventFrameLimit
		batch.size = proto.Size(batch.frame)
	}
	if err := s.buildInitialConnectionState(trafficManager, connectionSnapshots, batch.add); err != nil {
		return err
	}
	if err := batch.send(); err != nil {
		return err
	}
	if batchedSnapshot {
		if err := batch.sendFrame(&ConnectionEvents{SnapshotComplete: proto.Bool(true)}); err != nil {
			return err
		}
		batch.frame.SnapshotComplete = nil
		batch.size = 0
	}

	interval := time.Duration(request.Interval)
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	events := subscription.Events()
	for {
		if err := batch.checkStream(); err != nil {
			return err
		}
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-server.Context().Done():
			return server.Context().Err()
		case <-subscription.Done():
			return batch.checkStream()

		case event := <-events:
			// Drain only already queued events before checking the ticker and cancellation.
			for remaining := len(events); ; remaining-- {
				if protoEvent := s.applyConnectionEvent(event, connectionSnapshots); protoEvent != nil {
					if err := batch.add(protoEvent); err != nil {
						return err
					}
				}
				if remaining == 0 {
					break
				}
				event = <-events
			}
			if err := batch.send(); err != nil {
				return err
			}

		case <-ticker.C:
			if err := s.buildTrafficUpdates(trafficManager, connectionSnapshots, batch.add); err != nil {
				return err
			}
			if err := batch.send(); err != nil {
				return err
			}
		}
	}
}

const (
	connectionEventFrameLimit = 1024 * 1024
	// ConnectionEventSnapshotLimit bounds the cumulative size of batched reset data.
	ConnectionEventSnapshotLimit = 64 * 1024 * 1024
)

// ErrConnectionEventSnapshotTooLarge ends a batched reset before completion.
var ErrConnectionEventSnapshotTooLarge = status.Error(codes.ResourceExhausted, "connection snapshot exceeds its byte limit")

type connectionEventBatch struct {
	server       grpc.ServerStreamingServer[ConnectionEvents]
	frame        *ConnectionEvents
	size         int
	limit        int
	snapshotSize int
	subscription *trafficcontrol.ConnectionEventSubscription
	serviceCtx   context.Context
	instance     *Instance
}

func (b *connectionEventBatch) add(event *ConnectionEvent) error {
	if err := b.checkStream(); err != nil {
		return err
	}
	if b.limit > 0 {
		size := protowire.SizeTag(1) + protowire.SizeBytes(proto.Size(event))
		if size > b.limit {
			return status.Error(codes.ResourceExhausted, "connection event exceeds stream frame limit")
		}
		if size > b.limit-b.size {
			if err := b.send(); err != nil {
				return err
			}
			if size > b.limit-b.size {
				return status.Error(codes.ResourceExhausted, "connection event exceeds stream frame limit")
			}
		}
		b.size += size
	}
	b.frame.Events = append(b.frame.Events, event)
	return nil
}

func (b *connectionEventBatch) send() error {
	if len(b.frame.Events) == 0 && !b.frame.Reset_ {
		return nil
	}
	if b.frame.SnapshotComplete != nil {
		b.snapshotSize += b.size
		if b.snapshotSize > ConnectionEventSnapshotLimit {
			if err := b.checkStream(); err != nil {
				return err
			}
			return ErrConnectionEventSnapshotTooLarge
		}
	}
	if err := b.sendFrame(b.frame); err != nil {
		return err
	}
	b.frame = &ConnectionEvents{SnapshotComplete: b.frame.SnapshotComplete}
	b.size = proto.Size(b.frame)
	return nil
}

func (b *connectionEventBatch) checkStream() error {
	if err := b.server.Context().Err(); err != nil {
		return err
	}
	if b.subscription != nil {
		if err := b.serviceCtx.Err(); err != nil {
			return err
		}
		if b.instance.closeStarted.Load() || b.instance.ctx.Err() != nil {
			return status.Error(codes.Unavailable, "no active instance")
		}
		if b.subscription.Lost() {
			return status.Error(codes.Aborted, "connection events lost, subscribe again")
		}
	}
	return nil
}

func (b *connectionEventBatch) sendFrame(frame *ConnectionEvents) error {
	if err := b.checkStream(); err != nil {
		return err
	}
	if err := b.server.Send(frame); err != nil {
		return err
	}
	return b.checkStream()
}

const (
	connectionSnapshotChunkLimit = 256 * 1024
	connectionSnapshotTotalLimit = 4 * 1024 * 1024
)

func (s *StartedService) StreamConnectionSnapshot(_ *emptypb.Empty, stream grpc.ServerStreamingServer[ConnectionSnapshotChunk]) error {
	ctx := stream.Context()
	boxService, err := s.startedInstance(ctx)
	if err != nil {
		return err
	}
	trafficManager := boxService.trafficManager
	if trafficManager == nil {
		return status.Error(codes.FailedPrecondition, "connection tracking not available")
	}
	checkActive := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if boxService.closeStarted.Load() || boxService.ctx.Err() != nil {
			return status.Error(codes.Unavailable, "no active instance")
		}
		return nil
	}
	send := func(chunk *ConnectionSnapshotChunk) error {
		if err := checkActive(); err != nil {
			return err
		}
		return stream.Send(chunk)
	}

	chunk := &ConnectionSnapshotChunk{}
	var chunkSize, totalSize int
	var rangeErr error
	trafficManager.RangeConnections(func(metadata *trafficcontrol.TrackerMetadata) bool {
		if rangeErr = checkActive(); rangeErr != nil {
			return false
		}
		entry := &ConnectionSnapshotEntry{Id: metadata.ID.String(), ChainList: metadata.Chain}
		// Field 1 encodes each entry as a length-delimited message. Complete is omitted on data frames.
		entrySize := protowire.SizeTag(1) + protowire.SizeBytes(proto.Size(entry))
		if entrySize > connectionSnapshotChunkLimit || entrySize > connectionSnapshotTotalLimit-totalSize {
			rangeErr = status.Error(codes.ResourceExhausted, "connection snapshot exceeds size limit")
			return false
		}
		if entrySize > connectionSnapshotChunkLimit-chunkSize {
			if rangeErr = send(chunk); rangeErr != nil {
				return false
			}
			chunk = &ConnectionSnapshotChunk{}
			chunkSize = 0
		}
		chunk.Entries = append(chunk.Entries, entry)
		chunkSize += entrySize
		totalSize += entrySize
		return true
	})
	if rangeErr != nil {
		return rangeErr
	}
	if len(chunk.Entries) > 0 {
		if err := send(chunk); err != nil {
			return err
		}
	}
	return send(&ConnectionSnapshotChunk{Complete: true})
}

type connectionSnapshot struct {
	uplink     int64
	downlink   int64
	hadTraffic bool
}

func (s *StartedService) buildInitialConnectionState(manager *trafficcontrol.Manager, snapshots map[uuid.UUID]connectionSnapshot, emit func(*ConnectionEvent) error) error {
	for metadata := range manager.RangeConnections {
		if err := emit(newTrackedConnectionEvent(metadata, snapshots)); err != nil {
			return err
		}
	}

	for _, metadata := range manager.ClosedConnections() {
		conn := buildConnectionProto(metadata)
		conn.ClosedAt = metadata.ClosedAt.UnixMilli()
		if err := emit(&ConnectionEvent{
			Type:       ConnectionEventType_CONNECTION_EVENT_NEW,
			Id:         conn.Id,
			Connection: conn,
		}); err != nil {
			return err
		}
	}

	return nil
}

func newTrackedConnectionEvent(metadata *trafficcontrol.TrackerMetadata, snapshots map[uuid.UUID]connectionSnapshot) *ConnectionEvent {
	conn := buildConnectionProto(metadata)
	snapshots[metadata.ID] = connectionSnapshot{uplink: conn.UplinkTotal, downlink: conn.DownlinkTotal}
	return &ConnectionEvent{Type: ConnectionEventType_CONNECTION_EVENT_NEW, Id: conn.Id, Connection: conn}
}

func (s *StartedService) applyConnectionEvent(event trafficcontrol.ConnectionEvent, snapshots map[uuid.UUID]connectionSnapshot) *ConnectionEvent {
	switch event.Type {
	case trafficcontrol.ConnectionEventNew:
		if _, exists := snapshots[event.ID]; exists {
			return nil
		}
		return newTrackedConnectionEvent(event.Metadata, snapshots)
	case trafficcontrol.ConnectionEventClosed:
		delete(snapshots, event.ID)
		protoEvent := &ConnectionEvent{
			Type: ConnectionEventType_CONNECTION_EVENT_CLOSED,
			Id:   event.ID.String(),
		}
		closedAt := event.ClosedAt
		if closedAt.IsZero() && !event.Metadata.ClosedAt.IsZero() {
			closedAt = event.Metadata.ClosedAt
		}
		if closedAt.IsZero() {
			closedAt = time.Now()
		}
		protoEvent.ClosedAt = closedAt.UnixMilli()
		if event.Metadata.ID != uuid.Nil {
			conn := buildConnectionProto(event.Metadata)
			conn.ClosedAt = protoEvent.ClosedAt
			protoEvent.Connection = conn
		}
		return protoEvent
	default:
		return nil
	}
}

func (s *StartedService) buildTrafficUpdates(manager *trafficcontrol.Manager, snapshots map[uuid.UUID]connectionSnapshot, emit func(*ConnectionEvent) error) error {
	activeConnections := manager.Connections()
	previousCount := len(snapshots)
	matched := 0

	for _, metadata := range activeConnections {
		snapshot, exists := snapshots[metadata.ID]
		if !exists {
			if err := emit(newTrackedConnectionEvent(metadata, snapshots)); err != nil {
				return err
			}
			continue
		}
		matched++
		currentUpload := metadata.Upload.Load()
		currentDownload := metadata.Download.Load()
		uplinkDelta := currentUpload - snapshot.uplink
		downlinkDelta := currentDownload - snapshot.downlink
		if uplinkDelta < 0 || downlinkDelta < 0 {
			uplinkDelta, downlinkDelta = 0, 0
		}
		next := connectionSnapshot{uplink: currentUpload, downlink: currentDownload, hadTraffic: uplinkDelta > 0 || downlinkDelta > 0}
		if next != snapshot {
			snapshots[metadata.ID] = next
		}
		if next.hadTraffic || snapshot.hadTraffic {
			if err := emit(&ConnectionEvent{
				Type:          ConnectionEventType_CONNECTION_EVENT_UPDATE,
				Id:            metadata.ID.String(),
				UplinkDelta:   uplinkDelta,
				DownlinkDelta: downlinkDelta,
			}); err != nil {
				return err
			}
		}
	}

	// A matching sample has no missed close to reconcile. Build the index only
	// for the recovery path, using the same sample used for traffic deltas.
	if matched == previousCount {
		return nil
	}
	activeIndex := make(map[uuid.UUID]struct{}, len(activeConnections))
	for _, metadata := range activeConnections {
		activeIndex[metadata.ID] = struct{}{}
	}
	var closedIndex map[uuid.UUID]*trafficcontrol.TrackerMetadata
	for id := range snapshots {
		if _, exists := activeIndex[id]; exists {
			continue
		}
		if closedIndex == nil {
			closedIndex = make(map[uuid.UUID]*trafficcontrol.TrackerMetadata)
			for _, metadata := range manager.ClosedConnections() {
				closedIndex[metadata.ID] = metadata
			}
		}
		closedAt := time.Now()
		var conn *Connection
		if metadata, ok := closedIndex[id]; ok {
			if !metadata.ClosedAt.IsZero() {
				closedAt = metadata.ClosedAt
			}
			conn = buildConnectionProto(metadata)
			conn.ClosedAt = closedAt.UnixMilli()
		}
		if err := emit(&ConnectionEvent{
			Type:       ConnectionEventType_CONNECTION_EVENT_CLOSED,
			Id:         id.String(),
			ClosedAt:   closedAt.UnixMilli(),
			Connection: conn,
		}); err != nil {
			return err
		}
		delete(snapshots, id)
	}

	return nil
}

func buildConnectionProto(metadata *trafficcontrol.TrackerMetadata) *Connection {
	var rule string
	if metadata.Rule != nil {
		rule = metadata.Rule.String()
	}
	uplinkTotal := metadata.Upload.Load()
	downlinkTotal := metadata.Download.Load()
	var processInfo *ProcessInfo
	if metadata.Metadata.ProcessInfo != nil {
		processInfo = &ProcessInfo{
			ProcessId:    metadata.Metadata.ProcessInfo.ProcessID,
			UserId:       metadata.Metadata.ProcessInfo.UserId,
			UserName:     metadata.Metadata.ProcessInfo.UserName,
			PackageNames: metadata.Metadata.ProcessInfo.PackageNames,
		}
		if len(metadata.Metadata.ProcessInfo.ProcessPaths) > 0 {
			processInfo.ProcessPath = metadata.Metadata.ProcessInfo.ProcessPaths[0]
		}
	}
	return &Connection{
		Id:            metadata.ID.String(),
		Inbound:       metadata.Metadata.Inbound,
		InboundType:   metadata.Metadata.InboundType,
		IpVersion:     int32(metadata.Metadata.IPVersion),
		Network:       metadata.Metadata.Network,
		Source:        metadata.Metadata.Source.String(),
		Destination:   metadata.Metadata.Destination.String(),
		Domain:        metadata.Metadata.Domain,
		Protocol:      metadata.Metadata.Protocol,
		User:          metadata.Metadata.User,
		FromOutbound:  metadata.Metadata.Outbound,
		CreatedAt:     metadata.CreatedAt.UnixMilli(),
		UplinkTotal:   uplinkTotal,
		DownlinkTotal: downlinkTotal,
		Rule:          rule,
		Outbound:      metadata.Outbound,
		OutboundType:  metadata.OutboundType,
		ChainList:     metadata.Chain,
		ProcessInfo:   processInfo,
	}
}

func (s *StartedService) CloseConnection(ctx context.Context, request *CloseConnectionRequest) (*emptypb.Empty, error) {
	s.serviceAccess.RLock()
	boxService := s.instance
	s.serviceAccess.RUnlock()
	if boxService == nil {
		return nil, os.ErrInvalid
	}
	if boxService.trafficManager == nil {
		return nil, status.Error(codes.Unimplemented, "connection tracking not available")
	}
	targetConn := boxService.trafficManager.Connection(uuid.FromStringOrNil(request.Id))
	if targetConn != nil {
		targetConn.Close()
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) CloseAllConnections(ctx context.Context, empty *emptypb.Empty) (*emptypb.Empty, error) {
	s.serviceAccess.RLock()
	nowService := s.instance
	s.serviceAccess.RUnlock()
	if nowService != nil {
		if nowService.connectionManager != nil {
			nowService.connectionManager.CloseAll()
		}
		if nowService.trafficManager != nil {
			nowService.trafficManager.CloseAllConnections()
		}
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) GetDeprecatedWarnings(ctx context.Context, empty *emptypb.Empty) (*DeprecatedWarnings, error) {
	s.serviceAccess.RLock()
	if s.serviceStatus.Status != ServiceStatus_STARTED {
		s.serviceAccess.RUnlock()
		return nil, os.ErrInvalid
	}
	boxService := s.instance
	s.serviceAccess.RUnlock()
	manager, isCollecting := service.FromContext[deprecated.Manager](boxService.ctx).(*deprecatedManager)
	if !isCollecting {
		return &DeprecatedWarnings{}, nil
	}
	notes := manager.Get()
	selectedLocale := locale.FromContext(ctx)
	return &DeprecatedWarnings{
		Warnings: common.Map(notes, func(it deprecated.Note) *DeprecatedWarning {
			return &DeprecatedWarning{
				Message:           it.MessageForLocale(selectedLocale),
				Impending:         it.Impending(),
				MigrationLink:     it.MigrationLink,
				Description:       it.Description,
				DeprecatedVersion: it.DeprecatedVersion,
				ScheduledVersion:  it.ScheduledVersion,
			}
		}),
	}, nil
}

func (s *StartedService) GetStartedAt(ctx context.Context, empty *emptypb.Empty) (*StartedAt, error) {
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	return &StartedAt{StartedAt: s.startedAt.UnixMilli()}, nil
}

func (s *StartedService) SubscribeOutbounds(_ *emptypb.Empty, server grpc.ServerStreamingServer[OutboundList]) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	subscription, done, err := s.urlTestObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.urlTestObserver.UnSubscribe(subscription)
	statusSubscription, statusDone, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.serviceStatusObserver.UnSubscribe(statusSubscription)
	var lastSendTime time.Time
	for {
		s.serviceAccess.RLock()
		boxService := s.instance
		started := s.serviceStatus.Status == ServiceStatus_STARTED
		s.serviceAccess.RUnlock()
		var list OutboundList
		var graphChanged <-chan struct{}
		release := func() {}
		if started {
			snapshot, changed, snapshotRelease, snapshotErr := boxService.runtimeSnapshot()
			if snapshotErr != nil {
				return snapshotErr
			}
			boxService, graphChanged, release = snapshot, changed, snapshotRelease
			historyStorage := boxService.urlTestHistoryStorage
			outboundManager := boxService.outboundManager
			if lease, ok := adapter.RuntimeLeaseFromContext(boxService.ctx); ok {
				// Serialize one coherent inventory under the snapshot lease.
				outboundManager = lease.View().OutboundManager()
			}
			for _, ob := range outboundManager.Outbounds() {
				item := &GroupItem{
					Tag:  ob.Tag(),
					Type: ob.Type(),
				}
				if history := historyStorage.LoadURLTestHistory(group.RealTag(ob, N.NetworkTCP)); history != nil {
					item.UrlTestTime = history.Time.Unix()
					item.UrlTestDelay = int32(history.Delay)
				}
				list.Outbounds = append(list.Outbounds, item)
			}
			for _, ep := range boxService.endpointManager.Endpoints() {
				item := &GroupItem{
					Tag:  ep.Tag(),
					Type: ep.Type(),
				}
				if history := historyStorage.LoadURLTestHistory(group.RealTag(ep, N.NetworkTCP)); history != nil {
					item.UrlTestTime = history.Time.Unix()
					item.UrlTestDelay = int32(history.Delay)
				}
				list.Outbounds = append(list.Outbounds, item)
			}
		}
		release()
		err = server.Send(&list)
		if err != nil {
			return err
		}
		lastSendTime = time.Now()
		if stop, waitErr := s.waitRuntimeAPIUpdate(server.Context(), graphChanged, subscription, done, statusSubscription, statusDone); stop {
			return waitErr
		}
		throttleDelay := urlTestPushMinInterval - time.Since(lastSendTime)
		if throttleDelay <= 0 {
			continue
		}
		throttleTimer := time.NewTimer(throttleDelay)
		select {
		case <-throttleTimer.C:
		case <-s.ctx.Done():
			throttleTimer.Stop()
			return s.ctx.Err()
		case <-server.Context().Done():
			throttleTimer.Stop()
			return server.Context().Err()
		case <-done:
			throttleTimer.Stop()
			return nil
		case <-statusDone:
			throttleTimer.Stop()
			return nil
		}
		select {
		case <-subscription:
		default:
		}
		select {
		case <-statusSubscription:
		default:
		}
	}
}

func resolveOutbound(instance *Instance, tag string) (adapter.Outbound, error) {
	if tag == "" {
		return instance.outboundManager.Default(), nil
	}
	outbound, loaded := instance.outboundManager.Outbound(tag)
	if !loaded {
		return nil, status.Error(codes.NotFound, "outbound not found: "+tag)
	}
	return outbound, nil
}

func resolveTailscaleEndpoint(instance *Instance, tag string) (adapter.Endpoint, error) {
	endpointManager := instance.endpointManager
	endpoint, loaded := endpointManager.Get(tag)
	if !loaded {
		return nil, status.Error(codes.NotFound, "endpoint not found: "+tag)
	}
	if endpoint.Type() != C.TypeTailscale {
		return nil, status.Error(codes.InvalidArgument, "endpoint is not Tailscale: "+tag)
	}
	return endpoint, nil
}

func NewNetworkQualityTestProgress(progress networkquality.Progress) *NetworkQualityTestProgress {
	return &NetworkQualityTestProgress{
		Phase:                    int32(progress.Phase),
		DownloadCapacity:         progress.DownloadCapacity,
		UploadCapacity:           progress.UploadCapacity,
		DownloadRPM:              progress.DownloadRPM,
		UploadRPM:                progress.UploadRPM,
		IdleLatencyMs:            progress.IdleLatencyMs,
		ElapsedMs:                progress.ElapsedMs,
		DownloadCapacityAccuracy: int32(progress.DownloadCapacityAccuracy),
		UploadCapacityAccuracy:   int32(progress.UploadCapacityAccuracy),
		DownloadRPMAccuracy:      int32(progress.DownloadRPMAccuracy),
		UploadRPMAccuracy:        int32(progress.UploadRPMAccuracy),
	}
}

func NewNetworkQualityTestResult(result *networkquality.Result) *NetworkQualityTestProgress {
	return &NetworkQualityTestProgress{
		Phase:                    int32(networkquality.PhaseDone),
		DownloadCapacity:         result.DownloadCapacity,
		UploadCapacity:           result.UploadCapacity,
		DownloadRPM:              result.DownloadRPM,
		UploadRPM:                result.UploadRPM,
		IdleLatencyMs:            result.IdleLatencyMs,
		IsFinal:                  true,
		DownloadCapacityAccuracy: int32(result.DownloadCapacityAccuracy),
		UploadCapacityAccuracy:   int32(result.UploadCapacityAccuracy),
		DownloadRPMAccuracy:      int32(result.DownloadRPMAccuracy),
		UploadRPMAccuracy:        int32(result.UploadRPMAccuracy),
	}
}

func NewSTUNTestProgress(progress stun.Progress) *STUNTestProgress {
	return &STUNTestProgress{
		Phase:        int32(progress.Phase),
		ExternalAddr: progress.ExternalAddr,
		LatencyMs:    progress.LatencyMs,
		NatMapping:   int32(progress.NATMapping),
		NatFiltering: int32(progress.NATFiltering),
	}
}

func NewSTUNTestResult(result *stun.Result) *STUNTestProgress {
	return &STUNTestProgress{
		Phase:            int32(stun.PhaseDone),
		ExternalAddr:     result.ExternalAddr,
		LatencyMs:        result.LatencyMs,
		NatMapping:       int32(result.NATMapping),
		NatFiltering:     int32(result.NATFiltering),
		IsFinal:          true,
		NatTypeSupported: result.NATTypeSupported,
	}
}

func resolveEndpoint[T adapter.Endpoint](instance *Instance, tag string, endpointType string, endpointName string) (T, error) {
	var zero T
	endpointManager := instance.endpointManager
	endpoint, loaded := endpointManager.Get(tag)
	if !loaded {
		return zero, status.Error(codes.NotFound, "endpoint not found: "+tag)
	}
	if endpoint.Type() != endpointType {
		return zero, status.Error(codes.InvalidArgument, "endpoint is not "+endpointName+": "+tag)
	}
	return endpoint.(T), nil
}

type endpointStatusProvider interface {
	adapter.Endpoint
	StatusUpdated() <-chan struct{}
}

func subscribeEndpointStatus[T endpointStatusProvider](ctx context.Context, startedService *StartedService, endpointType string, send func([]T) error) error {
	return startedService.followInstance(ctx, func(runCtx context.Context, instance *Instance) error {
		runCtx, cancel := context.WithCancel(runCtx)
		var watchers sync.WaitGroup
		defer func() {
			cancel()
			watchers.Wait()
		}()
		var endpoints []T
		if instance != nil {
			for _, endpoint := range instance.endpointManager.Endpoints() {
				if endpoint.Type() == endpointType {
					endpoints = append(endpoints, endpoint.(T))
				}
			}
		}
		updated := make(chan struct{}, 1)
		updated <- struct{}{}
		for _, endpoint := range endpoints {
			provider := endpoint
			watchers.Go(func() {
				for {
					statusUpdated := provider.StatusUpdated()
					select {
					case updated <- struct{}{}:
					default:
					}
					select {
					case <-statusUpdated:
					case <-runCtx.Done():
						return
					}
				}
			})
		}

		for {
			select {
			case <-updated:
			case <-runCtx.Done():
				return nil
			}
			err := send(endpoints)
			if err != nil {
				return err
			}
		}
	})
}

type taggedStatusSource[T any] struct {
	tag       string
	subscribe func(ctx context.Context, listener func(T))
}

func streamTaggedStatus[T any](ctx context.Context, sources []taggedStatusSource[T], send func(statuses map[string]T) error) error {
	type subscription struct {
		tag      string
		latest   chan T
		finished chan struct{}
	}
	ctx, cancel := context.WithCancel(ctx)
	var waitGroup sync.WaitGroup
	defer func() {
		cancel()
		waitGroup.Wait()
	}()
	subscriptions := make([]subscription, 0, len(sources))
	for _, source := range sources {
		current := subscription{
			tag:      source.tag,
			latest:   make(chan T, 1),
			finished: make(chan struct{}),
		}
		subscriptions = append(subscriptions, current)
		waitGroup.Go(func() {
			defer close(current.finished)
			source.subscribe(ctx, func(status T) {
				storeLatestStatus(current.latest, status)
			})
		})
	}

	statuses := make(map[string]T, len(sources))
	for _, current := range subscriptions {
		select {
		case status := <-current.latest:
			statuses[current.tag] = status
		case <-current.finished:
			select {
			case status := <-current.latest:
				statuses[current.tag] = status
			default:
			}
		case <-ctx.Done():
			return nil
		}
	}
	err := send(statuses)
	if err != nil {
		return err
	}

	type taggedStatus struct {
		tag    string
		status T
	}
	updates := make(chan taggedStatus, len(sources))
	for _, current := range subscriptions {
		waitGroup.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case status := <-current.latest:
					select {
					case updates <- taggedStatus{tag: current.tag, status: status}:
					case <-ctx.Done():
						return
					}
				}
			}
		})
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case update := <-updates:
			statuses[update.tag] = update.status
			if err := send(statuses); err != nil {
				return err
			}
		}
	}
}

func storeLatestStatus[T any](slot chan T, status T) {
	select {
	case slot <- status:
		return
	default:
	}
	select {
	case <-slot:
	default:
	}
	select {
	case slot <- status:
	default:
	}
}

func (s *StartedService) StartNetworkQualityTest(
	request *NetworkQualityTestRequest,
	server grpc.ServerStreamingServer[NetworkQualityTestProgress],
) error {
	boxService, err := s.startedInstance(server.Context())
	if err != nil {
		return err
	}

	outbound, err := resolveOutbound(boxService, request.OutboundTag)
	if err != nil {
		return err
	}

	resolvedDialer := dialer.NewResolveDialer(boxService.ctx, outbound, true, "", adapter.DNSQueryOptions{}, 0)
	httpClient := networkquality.NewHTTPClient(resolvedDialer)
	defer httpClient.CloseIdleConnections()

	measurementClientFactory, err := networkquality.NewOptionalHTTP3Factory(resolvedDialer, request.Http3)
	if err != nil {
		return err
	}

	result, nqErr := networkquality.Run(networkquality.Options{
		ConfigURL:            request.ConfigURL,
		HTTPClient:           httpClient,
		NewMeasurementClient: measurementClientFactory,
		Serial:               request.Serial,
		MaxRuntime:           time.Duration(request.MaxRuntimeSeconds) * time.Second,
		Context:              server.Context(),
		OnProgress: func(p networkquality.Progress) {
			_ = server.Send(NewNetworkQualityTestProgress(p))
		},
	})
	if nqErr != nil {
		return server.Send(&NetworkQualityTestProgress{
			IsFinal: true,
			Error:   nqErr.Error(),
		})
	}
	return server.Send(NewNetworkQualityTestResult(result))
}

func (s *StartedService) StartSTUNTest(
	request *STUNTestRequest,
	server grpc.ServerStreamingServer[STUNTestProgress],
) error {
	boxService, err := s.startedInstance(server.Context())
	if err != nil {
		return err
	}

	outbound, err := resolveOutbound(boxService, request.OutboundTag)
	if err != nil {
		return err
	}

	resolvedDialer := dialer.NewResolveDialer(boxService.ctx, outbound, true, "", adapter.DNSQueryOptions{}, 0)

	result, stunErr := stun.Run(stun.Options{
		Server:  request.Server,
		Dialer:  resolvedDialer,
		Context: server.Context(),
		OnProgress: func(p stun.Progress) {
			_ = server.Send(NewSTUNTestProgress(p))
		},
	})
	if stunErr != nil {
		return server.Send(&STUNTestProgress{
			IsFinal: true,
			Error:   stunErr.Error(),
		})
	}
	return server.Send(NewSTUNTestResult(result))
}

func (s *StartedService) SubscribeTailscaleStatus(
	_ *emptypb.Empty,
	server grpc.ServerStreamingServer[TailscaleStatusUpdate],
) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	selectedLocale := locale.FromContext(server.Context())
	return s.followInstance(server.Context(), func(ctx context.Context, instance *Instance) error {
		type tailscaleEndpoint struct {
			tag      string
			provider adapter.TailscaleEndpoint
		}
		var endpoints []tailscaleEndpoint
		if instance != nil {
			for _, endpoint := range instance.endpointManager.Endpoints() {
				if endpoint.Type() != C.TypeTailscale {
					continue
				}
				provider, loaded := endpoint.(adapter.TailscaleEndpoint)
				if !loaded {
					continue
				}
				endpoints = append(endpoints, tailscaleEndpoint{
					tag:      endpoint.Tag(),
					provider: provider,
				})
			}
		}
		sources := common.Map(endpoints, func(endpoint tailscaleEndpoint) taggedStatusSource[*adapter.TailscaleEndpointStatus] {
			return taggedStatusSource[*adapter.TailscaleEndpointStatus]{
				tag: endpoint.tag,
				subscribe: func(subscribeCtx context.Context, listener func(*adapter.TailscaleEndpointStatus)) {
					_ = endpoint.provider.SubscribeTailscaleStatus(subscribeCtx, listener)
				},
			}
		})
		return streamTaggedStatus(ctx, sources, func(statuses map[string]*adapter.TailscaleEndpointStatus) error {
			protoEndpoints := make([]*TailscaleEndpointStatus, 0, len(endpoints))
			for _, endpoint := range endpoints {
				endpointStatus, found := statuses[endpoint.tag]
				if !found {
					continue
				}
				protoEndpoints = append(protoEndpoints, tailscaleEndpointStatusToProto(endpoint.tag, endpointStatus, selectedLocale))
			}
			return server.Send(&TailscaleStatusUpdate{
				Endpoints: protoEndpoints,
			})
		})
	})
}

func tailscaleEndpointStatusToProto(tag string, s *adapter.TailscaleEndpointStatus, selectedLocale *locale.Locale) *TailscaleEndpointStatus {
	userGroups := make([]*TailscaleUserGroup, len(s.UserGroups))
	for i, group := range s.UserGroups {
		peers := make([]*TailscalePeer, len(group.Peers))
		for j, peer := range group.Peers {
			peers[j] = tailscalePeerToProto(peer)
		}
		userGroups[i] = &TailscaleUserGroup{
			UserID:        group.UserID,
			LoginName:     group.LoginName,
			DisplayName:   group.DisplayName,
			ProfilePicURL: group.ProfilePicURL,
			Peers:         peers,
		}
	}
	result := &TailscaleEndpointStatus{
		EndpointTag:        tag,
		BackendState:       s.BackendState,
		StateText:          selectedLocale.TailscaleStateText(s.BackendState),
		AuthURL:            s.AuthURL,
		NetworkName:        s.NetworkName,
		MagicDNSSuffix:     s.MagicDNSSuffix,
		UserGroups:         userGroups,
		KeyAuth:            s.KeyAuth,
		CanShareFiles:      s.CanShareFiles,
		WaitingFileCount:   s.WaitingFileCount,
		ReceivingFileCount: s.ReceivingFileCount,
		UnreadFileCount:    s.UnreadFileCount,
		CertDomains:        s.CertDomains,
	}
	if s.Self != nil {
		result.Self = tailscalePeerToProto(s.Self)
	}
	if s.ExitNode != nil {
		result.ExitNode = tailscalePeerToProto(s.ExitNode)
	}
	return result
}

func tailscalePeerToProto(peer *adapter.TailscalePeer) *TailscalePeer {
	return &TailscalePeer{
		StableID:        peer.StableID,
		HostName:        peer.HostName,
		DnsName:         peer.DNSName,
		Os:              peer.OS,
		TailscaleIPs:    peer.TailscaleIPs,
		SshHostKeys:     peer.SSHHostKeys,
		Online:          peer.Online,
		ExitNode:        peer.ExitNode,
		ExitNodeOption:  peer.ExitNodeOption,
		ShareeNode:      peer.ShareeNode,
		Expired:         peer.Expired,
		Active:          peer.Active,
		CanReceiveFiles: peer.CanReceiveFiles,
		RxBytes:         peer.RxBytes,
		TxBytes:         peer.TxBytes,
		KeyExpiry:       peer.KeyExpiry,
		LastSeen:        peer.LastSeen,
	}
}

func (s *StartedService) StartTailscalePing(
	request *TailscalePingRequest,
	server grpc.ServerStreamingServer[TailscalePingResponse],
) error {
	boxService, release, err := s.startedGraphInstance(server.Context())
	if err != nil {
		return err
	}
	defer release()

	provider, _, err := resolveTailscaleProvider(boxService, request.EndpointTag)
	if err != nil {
		return err
	}

	return provider.StartTailscalePing(boxService.runtimeOperationContext(server.Context()), request.PeerIP, func(result *adapter.TailscalePingResult) {
		_ = server.Send(&TailscalePingResponse{
			LatencyMs:      result.LatencyMs,
			IsDirect:       result.IsDirect,
			Endpoint:       result.Endpoint,
			PeerRelay:      result.PeerRelay,
			DerpRegionID:   result.DERPRegionID,
			DerpRegionCode: result.DERPRegionCode,
			Error:          result.Error,
		})
	})
}

func (s *StartedService) SetTailscaleExitNode(ctx context.Context, request *SetTailscaleExitNodeRequest) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = boxService.runtimeOperationContext(ctx)

	endpoint, err := resolveTailscaleEndpoint(boxService, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	tsEndpoint, loaded := endpoint.(adapter.TailscaleEndpoint)
	if !loaded {
		return nil, status.Error(codes.FailedPrecondition, "endpoint does not support tailscale")
	}
	err = tsEndpoint.SetTailscaleExitNode(ctx, request.StableID)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) TailscaleLogout(ctx context.Context, request *TailscaleLogoutRequest) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = boxService.runtimeOperationContext(ctx)

	endpoint, err := resolveTailscaleEndpoint(boxService, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	tsEndpoint, loaded := endpoint.(adapter.TailscaleEndpoint)
	if !loaded {
		return nil, status.Error(codes.FailedPrecondition, "endpoint does not support tailscale")
	}
	err = tsEndpoint.Logout(ctx)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) TailscaleReauthenticate(ctx context.Context, request *TailscaleReauthenticateRequest) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = boxService.runtimeOperationContext(ctx)

	endpoint, err := resolveTailscaleEndpoint(boxService, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	tsEndpoint, loaded := endpoint.(adapter.TailscaleEndpoint)
	if !loaded {
		return nil, status.Error(codes.FailedPrecondition, "endpoint does not support tailscale")
	}
	err = tsEndpoint.Reauthenticate(ctx)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) GetTailscaleCertificate(ctx context.Context, request *TailscaleCertificateRequest) (*TailscaleCertificate, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = boxService.runtimeOperationContext(ctx)

	endpoint, err := resolveTailscaleEndpoint(boxService, request.EndpointTag)
	if err != nil {
		return nil, err
	}
	tsEndpoint, loaded := endpoint.(adapter.TailscaleEndpoint)
	if !loaded {
		return nil, status.Error(codes.FailedPrecondition, "endpoint does not support tailscale")
	}
	certificatePEM, privateKeyPEM, err := tsEndpoint.GetTailscaleCertificate(ctx, request.Domain, time.Duration(request.MinValiditySeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	return &TailscaleCertificate{
		CertificatePEM: certificatePEM,
		PrivateKeyPEM:  privateKeyPEM,
	}, nil
}

func (s *StartedService) SubscribeOpenConnectStatus(
	_ *emptypb.Empty,
	server grpc.ServerStreamingServer[OpenConnectStatusUpdate],
) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	selectedLocale := locale.FromContext(server.Context())
	return subscribeEndpointStatus(server.Context(), s, C.TypeOpenConnect, func(endpoints []adapter.OpenConnectEndpoint) error {
		return server.Send(&OpenConnectStatusUpdate{
			Endpoints: common.Map(endpoints, func(endpoint adapter.OpenConnectEndpoint) *OpenConnectEndpointStatus {
				return openConnectEndpointStatusToProto(endpoint.Tag(), endpoint.OpenConnectStatus(), selectedLocale)
			}),
		})
	})
}

func openConnectEndpointStatusToProto(tag string, endpointStatus adapter.OpenConnectStatus, selectedLocale *locale.Locale) *OpenConnectEndpointStatus {
	result := &OpenConnectEndpointStatus{
		EndpointTag: tag,
		State:       endpointStatus.State,
		StateText:   selectedLocale.VPNStateText(endpointStatus.State),
		Error:       endpointStatus.Error,
		TunnelInfo:  openConnectTunnelInfoToProto(endpointStatus.TunnelInfo),
	}
	if endpointStatus.AuthChallenge != nil {
		challenge := &OpenConnectAuthChallenge{
			Id:      endpointStatus.AuthChallenge.ID,
			Banner:  endpointStatus.AuthChallenge.Banner,
			Message: endpointStatus.AuthChallenge.Message,
			Error:   endpointStatus.AuthChallenge.Error,
		}
		if endpointStatus.AuthChallenge.Form != nil {
			challenge.Challenge = &OpenConnectAuthChallenge_Form{Form: &OpenConnectAuthForm{
				Fields: common.Map(endpointStatus.AuthChallenge.Form.Fields, func(field adapter.OpenConnectAuthFormField) *OpenConnectAuthFormField {
					return &OpenConnectAuthFormField{
						SubmissionKey: field.SubmissionKey,
						Name:          field.Name,
						Label:         field.Label,
						Kind:          field.Kind,
						Value:         field.Value,
						Options: common.Map(field.Options, func(option adapter.OpenConnectAuthFormChoice) *OpenConnectAuthFormChoice {
							return &OpenConnectAuthFormChoice{
								Value: option.Value,
								Label: option.Label,
							}
						}),
					}
				}),
			}}
		}
		if endpointStatus.AuthChallenge.Browser != nil {
			challenge.Challenge = &OpenConnectAuthChallenge_Browser{Browser: &OpenConnectBrowserRequest{
				Url:                 endpointStatus.AuthChallenge.Browser.URL,
				FinalURL:            endpointStatus.AuthChallenge.Browser.FinalURL,
				CookieNames:         endpointStatus.AuthChallenge.Browser.CookieNames,
				EarlyCookieNames:    endpointStatus.AuthChallenge.Browser.EarlyCookieNames,
				HeaderNames:         endpointStatus.AuthChallenge.Browser.HeaderNames,
				CallbackURLPrefixes: endpointStatus.AuthChallenge.Browser.CallbackURLPrefixes,
				CacheID:             endpointStatus.AuthChallenge.Browser.CacheID,
			}}
		}
		result.AuthChallenge = challenge
	}
	return result
}

func (s *StartedService) SubmitOpenConnectAuthResponse(ctx context.Context, request *OpenConnectAuthResponseSubmission) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	endpoint, err := resolveEndpoint[adapter.OpenConnectEndpoint](boxService, request.EndpointTag, C.TypeOpenConnect, "OpenConnect client")
	if err != nil {
		return nil, err
	}
	var authResponse adapter.OpenConnectAuthResponse
	form := request.GetForm()
	if form != nil {
		authResponse.Form = &adapter.OpenConnectAuthFormResponse{Values: form.Values}
	}
	browser := request.GetBrowser()
	if browser != nil {
		authResponse.Browser = &adapter.OpenConnectBrowserResult{
			FinalURL: browser.FinalURL,
			Cookies: common.Map(browser.Cookies, func(cookie *OpenConnectBrowserCookie) adapter.OpenConnectBrowserCookie {
				return adapter.OpenConnectBrowserCookie{Name: cookie.Name, Value: cookie.Value}
			}),
			Headers: common.Map(browser.Headers, func(header *OpenConnectBrowserHeader) adapter.OpenConnectBrowserHeader {
				return adapter.OpenConnectBrowserHeader{Name: header.Name, Values: header.Values}
			}),
		}
	}
	err = endpoint.CompleteAuthChallenge(request.ChallengeID, authResponse)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) CancelOpenConnectAuthChallenge(ctx context.Context, request *OpenConnectAuthChallengeCancel) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	endpoint, err := resolveEndpoint[adapter.OpenConnectEndpoint](boxService, request.EndpointTag, C.TypeOpenConnect, "OpenConnect client")
	if err != nil {
		return nil, err
	}
	err = endpoint.CancelAuthChallenge(request.ChallengeID)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) SubscribeOpenVPNStatus(
	_ *emptypb.Empty,
	server grpc.ServerStreamingServer[OpenVPNStatusUpdate],
) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	selectedLocale := locale.FromContext(server.Context())
	return subscribeEndpointStatus(server.Context(), s, C.TypeOpenVPNClient, func(endpoints []adapter.OpenVPNEndpoint) error {
		return server.Send(&OpenVPNStatusUpdate{
			Endpoints: common.Map(endpoints, func(endpoint adapter.OpenVPNEndpoint) *OpenVPNEndpointStatus {
				return openVPNEndpointStatusToProto(endpoint.Tag(), endpoint.OpenVPNStatus(), selectedLocale)
			}),
		})
	})
}

func openVPNEndpointStatusToProto(tag string, endpointStatus adapter.OpenVPNStatus, selectedLocale *locale.Locale) *OpenVPNEndpointStatus {
	result := &OpenVPNEndpointStatus{
		EndpointTag: tag,
		State:       endpointStatus.State,
		StateText:   selectedLocale.VPNStateText(endpointStatus.State),
		Error:       endpointStatus.Error,
		TunnelInfo:  openVPNTunnelInfoToProto(endpointStatus.TunnelInfo),
	}
	if endpointStatus.Challenge != nil {
		challenge := &OpenVPNChallenge{
			Id:            endpointStatus.Challenge.ID,
			Kind:          endpointStatus.Challenge.Kind,
			Username:      endpointStatus.Challenge.Username,
			Message:       endpointStatus.Challenge.Message,
			Url:           endpointStatus.Challenge.URL,
			SecretMessage: endpointStatus.Challenge.SecretMessage,
			Echo:          endpointStatus.Challenge.Echo,
			PreviousError: endpointStatus.Challenge.PreviousError,
		}
		if !endpointStatus.Challenge.Deadline.IsZero() {
			challenge.Deadline = endpointStatus.Challenge.Deadline.Unix()
		}
		result.Challenge = challenge
	}
	return result
}

func openConnectTunnelInfoToProto(tunnelInfo *adapter.OpenConnectTunnelInfo) *OpenConnectTunnelInfo {
	if tunnelInfo == nil {
		return nil
	}
	result := &OpenConnectTunnelInfo{
		Server:    tunnelInfo.Server,
		Flavor:    tunnelInfo.Flavor,
		Transport: tunnelInfo.Transport,
		Mtu:       tunnelInfo.MTU,
	}
	if !tunnelInfo.ConnectedSince.IsZero() {
		result.ConnectedSince = tunnelInfo.ConnectedSince.Unix()
	}
	result.Ipv4 = common.Map(tunnelInfo.IPv4, netip.Prefix.String)
	result.Ipv6 = common.Map(tunnelInfo.IPv6, netip.Prefix.String)
	result.Dns = common.Map(tunnelInfo.DNS, netip.Addr.String)
	return result
}

func openVPNTunnelInfoToProto(tunnelInfo *adapter.OpenVPNTunnelInfo) *OpenVPNTunnelInfo {
	if tunnelInfo == nil {
		return nil
	}
	result := &OpenVPNTunnelInfo{
		Server:  tunnelInfo.Server,
		Network: tunnelInfo.Network,
		Cipher:  tunnelInfo.Cipher,
		Mtu:     tunnelInfo.MTU,
	}
	if !tunnelInfo.ConnectedSince.IsZero() {
		result.ConnectedSince = tunnelInfo.ConnectedSince.Unix()
	}
	result.Ipv4 = common.Map(tunnelInfo.IPv4, netip.Prefix.String)
	result.Ipv6 = common.Map(tunnelInfo.IPv6, netip.Prefix.String)
	result.Dns = common.Map(tunnelInfo.DNS, netip.Addr.String)
	return result
}

func (s *StartedService) SubmitOpenVPNChallengeResponse(ctx context.Context, request *OpenVPNChallengeSubmission) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	endpoint, err := resolveEndpoint[adapter.OpenVPNEndpoint](boxService, request.EndpointTag, C.TypeOpenVPNClient, "OpenVPN client")
	if err != nil {
		return nil, err
	}
	err = endpoint.CompleteChallenge(request.ChallengeID, adapter.OpenVPNChallengeResponse{
		Username: request.Username,
		Password: request.Password,
		Secret:   request.Secret,
	})
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) CancelOpenVPNChallenge(ctx context.Context, request *OpenVPNChallengeCancel) (*emptypb.Empty, error) {
	boxService, release, err := s.startedGraphInstance(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	endpoint, err := resolveEndpoint[adapter.OpenVPNEndpoint](boxService, request.EndpointTag, C.TypeOpenVPNClient, "OpenVPN client")
	if err != nil {
		return nil, err
	}
	err = endpoint.CancelChallenge(request.ChallengeID)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *StartedService) SubscribeIKEv2Status(
	_ *emptypb.Empty,
	server grpc.ServerStreamingServer[IKEv2StatusUpdate],
) error {
	err := s.waitForStarted(server.Context())
	if err != nil {
		return err
	}
	selectedLocale := locale.FromContext(server.Context())
	return subscribeEndpointStatus(server.Context(), s, C.TypeIKEv2Client, func(endpoints []adapter.IKEv2Endpoint) error {
		return server.Send(&IKEv2StatusUpdate{
			Endpoints: common.Map(endpoints, func(endpoint adapter.IKEv2Endpoint) *IKEv2EndpointStatus {
				endpointStatus := endpoint.IKEv2Status()
				return &IKEv2EndpointStatus{
					EndpointTag: endpoint.Tag(),
					State:       endpointStatus.State,
					StateText:   selectedLocale.VPNStateText(endpointStatus.State),
					Error:       endpointStatus.Error,
					LastError:   endpointStatus.LastError,
					TunnelInfo:  ikev2TunnelInfoToProto(endpointStatus.TunnelInfo),
				}
			}),
		})
	})
}

func ikev2TunnelInfoToProto(tunnelInfo *adapter.IKEv2TunnelInfo) *IKEv2TunnelInfo {
	if tunnelInfo == nil {
		return nil
	}
	result := &IKEv2TunnelInfo{
		Server:    tunnelInfo.Server,
		Transport: tunnelInfo.Transport,
		Mtu:       tunnelInfo.MTU,
	}
	if tunnelInfo.LocalAddress.IsValid() {
		result.LocalAddress = tunnelInfo.LocalAddress.String()
	}
	if tunnelInfo.RemoteAddress.IsValid() {
		result.RemoteAddress = tunnelInfo.RemoteAddress.String()
	}
	if !tunnelInfo.ConnectedSince.IsZero() {
		result.ConnectedSince = tunnelInfo.ConnectedSince.Unix()
	}
	result.Ipv4 = common.Map(tunnelInfo.IPv4, netip.Prefix.String)
	result.Ipv6 = common.Map(tunnelInfo.IPv6, netip.Prefix.String)
	result.Dns = common.Map(tunnelInfo.DNS, netip.Addr.String)
	return result
}

func (s *StartedService) SendNotification(notification *adapter.Notification) error {
	s.notificationSubscriber.Emit(&NotificationEvent{
		Event: &NotificationEvent_Send{
			Send: &Notification{
				Identifier: notification.Identifier,
				TypeName:   notification.TypeName,
				TypeID:     notification.TypeID,
				Title:      notification.Title,
				Subtitle:   notification.Subtitle,
				Body:       notification.Body,
				OpenURL:    notification.OpenURL,
			},
		},
	})
	return nil
}

func (s *StartedService) CancelNotification(identifier string, typeID int32) error {
	s.notificationSubscriber.Emit(&NotificationEvent{
		Event: &NotificationEvent_Cancel{
			Cancel: &NotificationCancel{
				Identifier: identifier,
				TypeID:     typeID,
			},
		},
	})
	return nil
}

func (s *StartedService) SubscribeNotifications(empty *emptypb.Empty, server grpc.ServerStreamingServer[NotificationEvent]) error {
	subscription, done, err := s.notificationObserver.Subscribe()
	if err != nil {
		return err
	}
	defer s.notificationObserver.UnSubscribe(subscription)
	for {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-server.Context().Done():
			return server.Context().Err()
		case <-done:
			return nil
		case event := <-subscription:
			err = server.Send(event)
			if err != nil {
				return err
			}
		}
	}
}

func (s *StartedService) mustEmbedUnimplementedStartedServiceServer() {
}

func (s *StartedService) WriteMessage(level log.Level, message string) {
	item := &log.Entry{Level: level, Message: message}
	s.logAccess.Lock()
	s.logLines.push(item)
	s.logAccess.Unlock()
	s.logSubscriber.Emit(item)
	if s.debug {
		s.handler.WriteDebugMessage(message)
	}
}

func (s *StartedService) SavedLog() []*log.Entry {
	s.logAccess.RLock()
	defer s.logAccess.RUnlock()
	return s.logLines.array()
}

func (s *StartedService) Instance() *Instance {
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	return s.instance
}

func (s *StartedService) WaitStartedInstance(ctx context.Context) (*Instance, error) {
	subscription, done, err := s.serviceStatusObserver.Subscribe()
	if err != nil {
		return nil, err
	}
	defer s.serviceStatusObserver.UnSubscribe(subscription)
	for {
		s.serviceAccess.RLock()
		currentStatus := s.serviceStatus
		instance := s.instance
		s.serviceAccess.RUnlock()
		switch currentStatus.Status {
		case ServiceStatus_STARTED:
			return instance, nil
		case ServiceStatus_STARTING, ServiceStatus_STOPPING:
		case ServiceStatus_FATAL:
			return nil, E.New(currentStatus.ErrorMessage)
		default:
			return nil, os.ErrInvalid
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-subscription:
		case <-done:
			return nil, os.ErrClosed
		}
	}
}

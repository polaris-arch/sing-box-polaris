package boxruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	roots "github.com/sagernet/sing-box/common/certificate"
	"github.com/sagernet/sing-box/internal/runtimegraph"

	"github.com/fsnotify/fsnotify"
)

// A watcher only submits immutable-source transactions. It never mutates the
// rules in a published graph. Its callback does no graph lookup or native I/O.
type runtimeSourceProducer struct {
	box             *Box
	ctx             context.Context
	cancel          context.CancelFunc
	watcher         *fsnotify.Watcher
	rootStore       *roots.Store
	rootChanges     <-chan struct{}
	paths           map[string]bool
	remoteIntervals map[string]time.Duration
	remoteNext      map[string]time.Time
	remoteTick      time.Duration
	eventsDone      chan struct{}
	changed         chan struct{}
	active          chan struct{}
	done            chan struct{}
	activateOnce    sync.Once
	startOnce       sync.Once
	closeOnce       sync.Once
	startErr        error
	setupCloseErr   error
	closeErr        error
	fingerprint     string
}

type runtimeSourceRefreshFailure struct {
	message string
	remote  map[string]bool
}

func (p *runtimeSourceProducer) signal() {
	select {
	case <-p.ctx.Done():
		return
	default:
	}
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *runtimeSourceProducer) start() error {
	p.startOnce.Do(func() {
		if len(p.paths) > 0 {
			p.watcher, p.startErr = fsnotify.NewWatcher()
		}
		if p.startErr == nil && p.watcher != nil {
			directories := make(map[string]bool)
			for path := range p.paths {
				directories[filepath.Dir(path)] = true
			}
			for directory := range directories {
				if err := p.watcher.Add(directory); err != nil {
					p.setupCloseErr = p.watcher.Close()
					p.startErr = errors.Join(err, p.setupCloseErr)
					break
				}
			}
		}
		if p.startErr != nil {
			close(p.eventsDone)
			close(p.done)
			return
		}
		go p.events()
		go p.run()
	})
	return p.startErr
}

func (p *runtimeSourceProducer) activate() { p.activateOnce.Do(func() { close(p.active); p.signal() }) }
func (p *runtimeSourceProducer) stop()     { p.cancel() }
func (p *runtimeSourceProducer) close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		// A never-started candidate still has an observable completed worker.
		p.startOnce.Do(func() { close(p.eventsDone); close(p.done) })
		if p.watcher != nil {
			p.closeErr = errors.Join(p.setupCloseErr, p.watcher.Close())
		}
		<-p.eventsDone
		<-p.done
	})
	return p.closeErr
}

// Own the event loop so Close joins its actual tail, including setup failure.
// The higher-level fswatch v0.1.2 API exposes neither a loop join nor ownership
// of the local fsnotify watcher when Add fails during its Start method.
func (p *runtimeSourceProducer) events() {
	defer close(p.eventsDone)
	var events <-chan fsnotify.Event
	var failures <-chan error
	if p.watcher != nil {
		events = p.watcher.Events
		failures = p.watcher.Errors
	}
	var ticks <-chan time.Time
	if p.remoteTick > 0 {
		timer := time.NewTicker(p.remoteTick)
		defer timer.Stop()
		ticks = timer.C
	}
	for {
		select {
		case <-p.ctx.Done():
			return
		case _, ok := <-p.rootChanges:
			if !ok {
				p.rootChanges = nil
			} else {
				p.signal()
			}
		case <-ticks:
			p.signal()
		case event, ok := <-events:
			if !ok {
				return
			}
			if p.paths[event.Name] && event.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename|fsnotify.Remove) != 0 {
				p.signal()
			}
		case _, ok := <-failures:
			if !ok {
				return
			}
			p.signal()
		}
	}
}

func (p *runtimeSourceProducer) run() {
	defer close(p.done)
	select {
	case <-p.active:
	case <-p.ctx.Done():
		return
	}
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.changed:
		}
		for {
			wait, retry := p.refresh()
			if !retry {
				break
			}
			if wait == nil {
				// A persistence or API handoff owner may still be pending.
				// Retry this producer without requiring another file event.
				timer := time.NewTimer(250 * time.Millisecond)
				select {
				case <-p.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			select {
			case <-p.ctx.Done():
				return
			case <-wait:
			}
		}
	}
}

func (p *runtimeSourceProducer) refresh() (<-chan struct{}, bool) {
	c := p.box.runtime
	c.access.Lock()
	if c.stopped || p.ctx.Err() != nil {
		c.access.Unlock()
		return nil, false
	}
	if c.runtimeSourcePersistencePendingLocked() {
		c.access.Unlock()
		return nil, true
	}
	if c.preparing {
		done := c.workDone
		c.access.Unlock()
		return done, true
	}
	expected := c.active
	// Publication replaces both slices. Refresh and Plan only read these
	// snapshots, so an API handoff retry does not need to copy them.
	content := c.canonical
	previous := c.currentSources
	rootDigest := c.rootDigest
	active := false
	for _, r := range c.resources {
		if r.sourceProducer == p && r.fingerprint == p.fingerprint {
			active = true
			break
		}
	}
	c.access.Unlock()
	if !active || p.ctx.Err() != nil {
		return nil, false
	}
	// Startup may publish the source graph before stable ingress is ready.
	if !p.box.started.Load() || p.box.runtimeAPIHandoffPending() {
		return nil, true
	}
	// Avoid spending plan/receipt capacity on watcher noise or startup's
	// reconciliation signal when the captured bytes are still current.
	rootsCurrent := true
	if p.rootStore != nil {
		snapshot, err := p.rootStore.Snapshot(p.ctx)
		if err != nil {
			return nil, false
		}
		rootsCurrent = snapshot.Digest() == rootDigest
		snapshot.Release()
	}
	due := make(map[string]bool)
	now := time.Now()
	for identity, next := range p.remoteNext {
		if !now.Before(next) {
			due[identity] = true
		}
	}
	if len(due) == 0 && rootsCurrent && runtimeCheckSources(p.ctx, previous) == nil {
		if len(p.paths) != 0 {
			p.setRefreshError(expected, "", nil)
		}
		return nil, false
	}
	// A scheduled refresh also fetches remote sources that still use an
	// initial file. Use the same set when deciding if a failure was retried.
	for _, source := range previous {
		if source.remoteURL != "" && source.path != "" {
			due[source.identity] = true
		}
	}
	if p.refreshSources(expected, content, previous, due) {
		return nil, true
	}
	// Only consume a tick once its attempt has settled. Count from the
	// original deadline so a download cannot push us past the next tick.
	for identity := range due {
		if next := p.remoteNext[identity]; !now.Before(next) {
			interval := p.remoteIntervals[identity]
			p.remoteNext[identity] = now.Add(interval - now.Sub(next)%interval)
		}
	}
	return nil, false
}

func (p *runtimeSourceProducer) refreshSources(expected RuntimeIdentity, content []byte, previous []runtimeSourceSnapshot, due map[string]bool) (retry bool) {
	c := p.box.runtime
	planContext := context.WithValue(p.ctx, runtimeSourceRefreshKey{}, due)
	plan, err := p.planSourceRefresh(planContext, expected, content)
	if err != nil || !plan.Applicable {
		if p.refreshBlocked(expected) {
			return true
		}
		// Codes are bounded and do not echo credentials or mutable source bytes.
		for _, problem := range plan.Errors {
			p.box.logger.Warn("runtime source refresh rejected: ", problem.Code)
		}
		if len(plan.Errors) != 0 {
			p.setRefreshError(expected, plan.Errors[0].Code, due)
		}
		return false
	}
	// An unchanged successful download does not consume a graph revision or
	// accumulate executable no-op plans. Only this producer's unused plan is
	// removed, under the same coordinator guard used for plan admission.
	c.access.Lock()
	record := c.plans[plan.TransactionID]
	unchanged := plan.NoOp && c.active == expected && bytes.Equal(c.canonical, content) && record != nil && record.actor == runtimeSourceProducerActor && !record.consumed && !record.inFlight && runtimeEqualSourceSnapshots(previous, record.sources)
	if unchanged {
		c.planStorage -= record.storageCharge
		delete(c.plans, plan.TransactionID)
		c.currentSources = record.sources // same bytes, later download time
	}
	c.access.Unlock()
	if unchanged {
		p.box.cacheRuntimeSources(previous, record.sources)
		p.setRefreshError(expected, "", due)
		return false
	}
	operation, err := p.box.applyRuntimeConfig(p.ctx, runtimeSourceProducerActor, RuntimeConfigApply{
		ContractVersion: RuntimeConfigContractVersion, PlanID: plan.PlanID,
		TransactionID: plan.TransactionID, Expected: expected,
		CandidateDigest: plan.CandidateDigest, AcceptedImpactDigest: plan.ImpactDigest,
	})
	if err != nil {
		return p.refreshBlocked(expected)
	}
	if !plan.NoOp && operation.Active == expected {
		// A control change can also win while Apply is preparing the graph.
		c.access.Lock()
		changed := c.active != expected
		c.access.Unlock()
		if changed {
			return true
		}
		p.box.logger.Warn("runtime source refresh candidate was not published; current closure retained")
		if len(operation.Errors) != 0 {
			p.setRefreshError(expected, operation.Errors[0].Code, due)
		}
	}
	return false
}

func (p *runtimeSourceProducer) refreshBlocked(expected RuntimeIdentity) bool {
	c := p.box.runtime
	c.access.Lock()
	changed := c.active != expected || c.preparing || c.runtimeSourcePersistencePendingLocked()
	c.access.Unlock()
	return changed || p.box.runtimeAPIHandoffPending()
}

// Republishing accepted bytes does not prove a failed download recovered.
// Keep only failed sources whose last download the candidate actually reused.
func (c *runtimeCoordinator) inheritSourceError(next, current *runtimeView, sources []runtimeSourceSnapshot) {
	failure := current.sourceRefreshError.Load()
	if failure == nil || len(failure.remote) == 0 {
		return
	}
	c.access.Lock()
	previous := c.currentSources
	c.access.Unlock()
	pending := make(map[string]bool)
	for _, source := range sources {
		if failure.remote[source.identity] && source.reusedDownload(previous) {
			pending[source.identity] = true
		}
	}
	if len(pending) != 0 {
		next.sourceRefreshError.Store(&runtimeSourceRefreshFailure{message: failure.message, remote: pending})
	}
}

func (p *runtimeSourceProducer) setRefreshError(expected RuntimeIdentity, code string, checkedRemote map[string]bool) {
	lease, err := p.box.runtime.store.Acquire()
	if err != nil {
		return
	}
	defer lease.Release()
	if view, ok := lease.View().(*runtimeView); ok && view.identity == expected.graphRevision() {
		// A refresh has one bounded diagnostic for the batch. Sources may be
		// due at different times, so retire each one only after its own retry.
		var failure *runtimeSourceRefreshFailure
		if code != "" {
			failure = &runtimeSourceRefreshFailure{message: "managed source batch: " + code, remote: checkedRemote}
		}
		if previous := view.sourceRefreshError.Load(); previous != nil && len(previous.remote) != 0 {
			if len(checkedRemote) == 0 {
				return
			}
			pending := maps.Clone(previous.remote)
			if failure != nil {
				maps.Copy(pending, checkedRemote)
				failure.remote = pending
			} else {
				for identity := range checkedRemote {
					delete(pending, identity)
				}
				if len(pending) != 0 {
					failure = &runtimeSourceRefreshFailure{message: previous.message, remote: pending}
				}
			}
		}
		view.sourceRefreshError.Store(failure)
	}
}

func (s *Box) prepareRuntimeSourceProducer(g *preparedRuntimeGraph, sources []runtimeSourceSnapshot) error {
	var paths []string
	var identity []byte
	remoteIntervals := make(map[string]time.Duration)
	// Deadlines outlive this producer: adding a source must not postpone others.
	remoteNext := make(map[string]time.Time)
	var remoteTick time.Duration
	for _, source := range sources {
		if source.remoteURL != "" {
			interval := source.updateInterval
			if interval <= 0 {
				interval = 24 * time.Hour
			}
			remoteIntervals[source.identity] = interval
			remoteNext[source.identity] = source.updated.Add(interval)
			if remoteTick == 0 || interval < remoteTick {
				remoteTick = interval
			}
			identity = append(identity, []byte(fmt.Sprintf("remote:%d:%s:%d", len(source.identity), source.identity, interval))...)
		}
		if source.path == "" {
			continue
		}
		paths = append(paths, source.path)
		identity = append(identity, []byte(fmt.Sprintf("%d:%s%d:%s", len(source.identity), source.identity, len(source.path), source.path))...)
	}
	if len(paths) == 0 && len(remoteIntervals) == 0 && g.rootResource == nil {
		return nil
	}
	if g.rootResource != nil {
		identity = append(identity, []byte(fmt.Sprintf("roots:%s:%d", g.rootResource.id.Incarnation, g.rootResource.id.Sequence))...)
	}
	fingerprint := "source-producer:" + runtimeDigest(identity)
	c := s.runtime
	c.access.Lock()
	var resource *runtimeResource
	for _, old := range c.resources {
		if old.fingerprint == fingerprint {
			resource = old
			break
		}
	}
	if resource == nil && (c.stopped || c.resourceSequence == math.MaxUint64 || c.runtimeCatalogFullLocked(g)) {
		c.access.Unlock()
		return errors.New("source producer resource capacity exhausted")
	}
	var id adapter.RuntimeResourceID
	if resource == nil {
		c.resourceSequence++
		id = adapter.RuntimeResourceID{Incarnation: c.active.Incarnation, Sequence: c.resourceSequence}
	}
	c.access.Unlock()
	if resource == nil {
		dependency, err := c.stable.owner.Acquire()
		if err != nil {
			return err
		}
		resource = &runtimeResource{id: id, fingerprint: fingerprint, kind: "source-producer", components: make(map[string]*runtimeComponent)}
		dependencies := []adapter.RuntimeResourceLease{dependency}
		if g.rootResource != nil {
			lease, acquireErr := g.rootResource.owner.Acquire()
			if acquireErr != nil {
				dependency.Release()
				return acquireErr
			}
			dependencies = append(dependencies, lease)
		}
		resource.owner, err = runtimegraph.NewResourceOwner(c.ctx, id, dependencies, func() error { return resource.scope.Close() })
		for _, held := range dependencies {
			held.Release()
		}
		if err != nil {
			return err
		}
		resource.scope = adapter.NewScope(resource.owner.Context(), s.logger)
		g.created = append(g.created, resource)
		c.access.Lock()
		c.catalog[id] = resource
		c.access.Unlock()
		ctx, cancel := context.WithCancel(resource.scope.Context())
		p := &runtimeSourceProducer{box: s, ctx: ctx, cancel: cancel, changed: make(chan struct{}, 1), active: make(chan struct{}), done: make(chan struct{}), eventsDone: make(chan struct{}), fingerprint: fingerprint, paths: make(map[string]bool), remoteIntervals: remoteIntervals, remoteNext: remoteNext, remoteTick: remoteTick}
		if g.rootResource != nil {
			p.rootStore = g.rootResource.rootStore
			p.rootChanges = p.rootStore.RuntimeChanges()
		}
		for _, path := range paths {
			p.paths[path] = true
		}
		resource.scope.Add(p.close)
		resource.sourceProducer = p
		resource.addRuntimeStop(p.stop, nil)
		g.activate = append(g.activate, p.activate)
	}
	reservation, err := resource.owner.Acquire()
	if err != nil {
		return err
	}
	g.construction = append(g.construction, reservation)
	g.resources = append(g.resources, resource)
	return nil
}

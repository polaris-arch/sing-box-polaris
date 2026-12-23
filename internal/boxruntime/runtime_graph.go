package boxruntime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxService "github.com/sagernet/sing-box/adapter/service"
	roots "github.com/sagernet/sing-box/common/certificate"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/runtimeclock"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/fakeip"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	protocolTor "github.com/sagernet/sing-box/protocol/tor"
	protocolTun "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-tun"
)

type runtimeHostPort struct {
	inbound *protocolTun.Inbound
	id      adapter.RuntimeResourceID
}

// Distinct endpoints can share a dependency owner, for example via pushed DNS.
type runtimeEndpointSource struct {
	*runtimegraph.ResourceOwner
	tag string
}

// Routing state is immutable once passed to NewGraph. The refresh diagnostic
// belongs to this view and does not alter its accepted source bytes.
type runtimeView struct {
	platform           *route.RuntimePlatform
	histories          map[string]*urltest.HistoryStorage
	historyConsumers   map[string][]*urltest.HistoryStorage
	referenceOptions   *route.RuntimeReferenceOptions
	referenceResources map[any]adapter.RuntimeResourceID
	apiIdentities      map[string]adapter.RuntimeAPIIdentity
	identity           adapter.RuntimeRevision
	sourceDigests      map[string]string
	sourceRefreshError atomic.Pointer[runtimeSourceRefreshFailure]
	router             adapter.Router
	dns                adapter.DNSRouter
	dnsQueryTimeout    time.Duration
	inbounds           adapter.InboundManager
	outbounds          adapter.OutboundManager
	endpoints          adapter.EndpointManager
	transports         adapter.DNSTransportManager
	httpClients        *httpclient.Manager
	dashboardHTTP      map[runtimeDashboardHTTPKey]adapter.HTTPTransport
	network            adapter.NetworkManager
	ports              map[tun.Port]adapter.RuntimeResourceID
	hostPorts          []runtimeHostPort
	componentIDs       map[string]adapter.RuntimeResourceID
	localRuleEndpoints map[string]adapter.RuntimeResourceID
}

func (v *runtimeView) Identity() adapter.RuntimeRevision                { return v.identity }
func (v *runtimeView) Router() adapter.Router                           { return v.router }
func (v *runtimeView) RuntimeDNSQueryTimeout() time.Duration            { return v.dnsQueryTimeout }
func (v *runtimeView) DNSRouter() adapter.DNSRouter                     { return v.dns }
func (v *runtimeView) InboundManager() adapter.InboundManager           { return v.inbounds }
func (v *runtimeView) OutboundManager() adapter.OutboundManager         { return v.outbounds }
func (v *runtimeView) EndpointManager() adapter.EndpointManager         { return v.endpoints }
func (v *runtimeView) DNSTransportManager() adapter.DNSTransportManager { return v.transports }
func (v *runtimeView) NetworkManager() adapter.NetworkManager           { return v.network }

func (v *runtimeView) RuntimeLocalRuleSetStatus(tag string) (adapter.RuleSetLoadStatus, bool) {
	digest, present := v.sourceDigests[tag]
	if !present {
		return adapter.RuleSetLoadStatus{}, false
	}
	status := adapter.RuleSetLoadStatus{
		ActiveDigest: digest, Revision: v.identity.Revision, WatcherState: "managed-source",
	}
	if refreshError := v.sourceRefreshError.Load(); refreshError != nil {
		status.LastError = refreshError.message
	}
	return status, true
}

func (v *runtimeView) RuntimePortResource(port tun.Port) (adapter.RuntimeResourceID, bool) {
	if id, ok := v.ports[port]; ok {
		return id, true
	}
	for _, binding := range v.hostPorts {
		if current := binding.inbound.RuntimeHostPort(); current != nil && current == port {
			return binding.id, true
		}
	}
	return adapter.RuntimeResourceID{}, false
}

func (v *runtimeView) HostPortFor(source adapter.RuntimeResourceSource) tun.RoutedPort {
	// A local service grant (or explicit block) must reach the endpoint's
	// inbound rules. Other endpoints still use the host's normal TUN path.
	if endpoint, bound := source.(runtimeEndpointSource); bound {
		if id, listed := v.localRuleEndpoints[endpoint.tag]; listed && id == endpoint.ID() {
			return nil
		}
	}
	for _, binding := range v.hostPorts {
		if port := binding.inbound.RuntimeHostPort(); port != nil {
			return port
		}
	}
	return nil
}

func (v *runtimeView) RuntimeOutboundResource(outbound adapter.Outbound) (adapter.RuntimeResourceID, bool) {
	id, ok := v.referenceResources[outbound]
	return id, ok
}

type runtimeResource struct {
	certificateClaims []runtimeCertificateClaim
	postBindEffects   []runtimePostBindRecord
	sourceProducer    *runtimeSourceProducer
	rootStore         *roots.Store
	id                adapter.RuntimeResourceID
	kind              string
	fingerprint       string
	owner             *runtimegraph.ResourceOwner
	scope             *adapter.Scope
	networkReady      bool // guarded by coordinator.access; components immutable once true
	components        map[string]*runtimeComponent
	// stop seals producer roots, without canceling existing foreground work.
	stop      func()
	stopFinal func()
}

type runtimeComponent struct {
	platform      *route.RuntimePlatform
	service       adapter.Service
	clock         *runtimeclock.Service
	endpoint      adapter.Endpoint
	provider      adapter.CertificateProviderService
	httpClients   *httpclient.Manager
	dashboardHTTP map[runtimeDashboardHTTPKey]adapter.HTTPTransport
	history       *urltest.HistoryStorage
	inbound       adapter.Inbound
	outbound      adapter.Outbound
	naiveClient   func(context.Context) context.Context
	transport     adapter.DNSTransport
	ruleSet       adapter.RuleSet
	router        *route.Router
	dns           *dns.Router
}

type preparedRuntimeGraph struct {
	platformRequest          context.Context
	platform                 *route.RuntimePlatform
	apiHandoffs              []adapter.RuntimeAPIHandoff
	probeResets              []func()
	checkCertificateClaims   func([]runtimeCertificateClaim) error
	bindCertificateStorage   func(string, os.FileInfo) error
	certificateClaimContext  context.Context
	certificateClaims        []runtimeCertificateClaim
	dnsStores                []*cachefile.DNSRuntimeView
	published                bool // written at commit; cleanup reads after the preparing operation joins
	postBindNext             []runtimePostBindRecord
	postBindPrevious         []runtimePostBindRecord
	postBindStaged           []runtimePostBindRecord
	postBindSuspended        []runtimePostBindRecord
	postBindError            error
	rootResource             *runtimeResource
	rootSnapshot             *roots.RootSnapshot
	rootDigest               [32]byte
	logPublication           func()
	logChange                *log.RuntimeOptionsChange
	clientImpactPolicy       RuntimeClientImpactPolicyVersion
	endpointTransaction      *runtimeEndpointTransaction
	torHandoffs              map[string]*protocolTor.Outbound
	torSuspended             []*protocolTor.Outbound
	tunTransaction           *protocolTun.RuntimeSetTransaction
	tunRestorationError      error
	certificateManager       *certificate.Manager
	stagedProviders          []adapter.RuntimeStagedEffect
	componentPreparation     *atomic.Pointer[preparedRuntimeGraph]
	dnsPreparation           atomic.Pointer[adapter.RuntimeDNSPreparation]
	dialDNS                  *route.RuntimeDialDNSRouter
	effectAccess             sync.Mutex
	effectRegistrationClosed bool
	inlineEffects            []adapter.RuntimeStagedEffect
	externalEffectsAttempted bool
	compensationError        error
	certCompensationError    error
	fakeIPCompensationError  error
	serviceManager           *boxService.Manager
	endpointManager          *endpoint.Manager
	inboundManager           *inbound.Manager
	listenerTransaction      *listener.ListenerSetTransaction
	listenerRestoration      *listener.Restoration
	fakeIPMigration          *fakeip.RangeMigration
	graph                    *runtimegraph.Graph
	view                     *runtimeView
	resources                []*runtimeResource
	created                  []*runtimeResource
	catalogRechecked         bool
	construction             []adapter.RuntimeResourceLease
	activate                 []func()
	abortOnce                sync.Once
	outboundManager          *outbound.Manager
	transportManager         *dns.TransportManager
	options                  option.Options
	initial                  bool
	tunDependencies          map[string]string
	stages                   [4]bool
}

func (g *preparedRuntimeGraph) releaseConstruction() {
	if g.componentPreparation != nil {
		g.componentPreparation.Store(nil)
	}
	if g.dialDNS != nil {
		g.dialDNS.ReleaseCandidate()
	}
	if g.rootSnapshot != nil {
		g.rootSnapshot.Release()
		g.rootSnapshot = nil
	}
	for _, lease := range g.construction {
		lease.Release()
	}
	g.construction = nil
}

// compensationError carries log, API handoff and endpoint compensation;
// fake-IP cache restore and certificate compensation are tracked separately
// so diagnosis points at the owner that failed.
func (s *Box) recordRuntimeCompensation(record *runtimePlanRecord, g *preparedRuntimeGraph) {
	if g == nil || g.compensationError == nil && g.fakeIPCompensationError == nil {
		return
	}
	s.runtime.access.Lock()
	defer s.runtime.access.Unlock()
	if g.compensationError != nil {
		if g.endpointTransaction != nil && g.endpointTransaction.restoreErr != nil {
			record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "SYSTEM_ENDPOINT_RESTORATION_INCOMPLETE", Path: "endpoints", Message: "candidate unpublished; previous system endpoint restoration is unconfirmed"})
		}
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "COMPENSATION_INCOMPLETE", Message: "candidate unpublished; log, API handoff or endpoint compensation completion is unconfirmed"})
	}
	if g.fakeIPCompensationError != nil {
		record.operation.Errors = append(record.operation.Errors, RuntimePlanError{Code: "COMPENSATION_INCOMPLETE", Path: "dns.servers", Message: "candidate unpublished; restore of the previous fake-IP cache image is unconfirmed"})
	}
}

func (g *preparedRuntimeGraph) abort() {
	g.abortOnce.Do(func() {
		if !g.published {
			if g.logChange != nil {
				g.compensationError = errors.Join(g.compensationError, g.logChange.Abort())
			}
			for _, handoff := range g.apiHandoffs {
				g.compensationError = errors.Join(g.compensationError, handoff.Abort())
			}
			postBindAbsent := g.suspendRuntimeCandidateEffects()
			_ = g.restoreRuntimeListenersWithEffects(postBindAbsent)
			g.restoreRuntimeTun()
			if g.endpointTransaction != nil {
				g.compensationError = errors.Join(g.compensationError, g.endpointTransaction.Compensate(context.Background()))
			}
			if len(g.torSuspended) != 0 {
				g.compensationError = errors.Join(g.compensationError, g.restoreRuntimeTorHandoffs())
			}
			g.compensateRuntimeCertificates()
			if g.fakeIPMigration != nil {
				g.fakeIPMigration.Abort()
				g.fakeIPMigration.ActivatePersistence()
			}
		}
		for _, resource := range g.created {
			if resource.stop != nil {
				resource.stop()
			}
			if resource.stopFinal != nil {
				resource.stopFinal()
			}
		}
		if g.graph != nil {
			_ = g.graph.Discard()
		}
		for _, resource := range g.created {
			resource.owner.Seal()
		}
		g.releaseConstruction()
	})
}

// waitRuntimeResources is observation only. A timeout does not release another
// owner's leases, erase its sticky result or mark it closed.
func waitRuntimeResources(ctx context.Context, resources []*runtimeResource) error {
	for _, resource := range resources {
		if err := resource.owner.WaitClosed(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Only the preparing owner mutates producer hooks, before networkReady/publication.
func (r *runtimeResource) addRuntimeStop(producer, final func()) {
	if producer != nil {
		previous := r.stop
		r.stop = func() {
			if previous != nil {
				previous()
			}
			producer()
		}
	}
	if final != nil {
		previous := r.stopFinal
		r.stopFinal = func() {
			if previous != nil {
				previous()
			}
			final()
		}
	}
}

// Only proven-successful closed allocations leave the capacity census. Failed
// cleanup and active/retained allocations remain charged across later applies.
func (c *runtimeCoordinator) pruneRuntimeCatalogLocked() {
	for id, resource := range c.catalog {
		select {
		case <-resource.owner.Closed():
			if resource.owner.WaitClosed(context.Background()) == nil {
				delete(c.catalog, id)
			}
		default:
		}
	}
}

// Close workers may finish after preparation's initial prune. Recheck once
// across all allocations in this preparation without joining any worker.
func (c *runtimeCoordinator) runtimeCatalogFullLocked(g *preparedRuntimeGraph) bool {
	if len(c.catalog) >= runtimeResourceLimit && !g.catalogRechecked {
		g.catalogRechecked = true
		c.pruneRuntimeCatalogLocked()
	}
	return len(c.catalog) >= runtimeResourceLimit
}

// Sample the excess beyond the current and candidate resources. The catalog
// is fixed under access, but individual owners can still make progress.
func (c *runtimeCoordinator) runtimeCatalogPressureLocked(g *preparedRuntimeGraph) string {
	member := make(map[*runtimeResource]bool, len(c.resources)+len(g.created))
	for _, resources := range [][]*runtimeResource{c.resources, g.created} {
		for _, resource := range resources {
			member[resource] = true
		}
	}
	var referenced, closing, closed, quarantined, unreadable, unreferenced int
	for _, resource := range c.catalog {
		if member[resource] {
			continue
		}
		snapshot := resource.owner.CleanupSnapshot()
		switch {
		case !snapshot.Available:
			unreadable++
		case snapshot.Failed:
			quarantined++
		case snapshot.Closing():
			closing++
		case snapshot.Closed():
			closed++
		case snapshot.References != 0:
			referenced++
		default:
			unreferenced++
		}
	}
	return fmt.Sprintf("retained_referenced=%d retained_closing=%d retained_closed=%d retained_quarantined=%d retained_unreadable=%d retained_unreferenced=%d", referenced, closing, closed, quarantined, unreadable, unreferenced)
}

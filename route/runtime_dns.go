package route

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	D "github.com/sagernet/sing-box/dns"

	"github.com/miekg/dns"
)

// RuntimeDNSRouter is the stable application-query ingress. Nested dialers use
// the leaf returned by RuntimeView.DNSRouter instead. Each call admits current,
// even when its carrier context contains an older routing continuation.
type RuntimeDNSRouter struct{ admission adapter.RuntimeAdmission }

func NewRuntimeDNSRouter(admission adapter.RuntimeAdmission) *RuntimeDNSRouter {
	return &RuntimeDNSRouter{admission: admission}
}

func (*RuntimeDNSRouter) Start(adapter.StartStage, *adapter.Scope) error { return nil }

func (r *RuntimeDNSRouter) Exchange(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions) (*dns.Msg, error) {
	lease, err := r.admission.Acquire()
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	return lease.View().DNSRouter().Exchange(adapter.ContextWithRuntimeLease(ctx, lease), message, options)
}

func (r *RuntimeDNSRouter) ExchangeAsync(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions, callback func(*dns.Msg, error)) {
	lease, err := r.admission.Acquire()
	if err != nil {
		callback(nil, err)
		return
	}
	invocation, forkErr := lease.Fork()
	if forkErr != nil {
		lease.Release()
		callback(nil, forkErr)
		return
	}
	defer invocation.Release()
	var once sync.Once
	finished := func(response *dns.Msg, err error) {
		once.Do(func() { defer lease.Release(); callback(response, err) })
	}
	// Invocation and callback are independent: a synchronous callback can return
	// before the leaf's stack unwinds, and a deferred callback can outlive it.
	defer func() {
		if recovered := recover(); recovered != nil {
			once.Do(lease.Release)
			panic(recovered)
		}
	}()
	ctx = adapter.ContextWithRuntimeLease(ctx, invocation)
	// A DNS carrier can outlive the policy that admitted it. Enrich its
	// ownership data to the level required by this query's graph.
	if metadata := adapter.ContextFrom(ctx); metadata != nil && metadata.Source.Addr.IsValid() {
		if leaf, ok := invocation.View().Router().(*Router); ok && leaf.findProcessLevel(true) > metadata.ProcessLookupLevel {
			ctx, metadata = adapter.ExtendContext(ctx)
			leaf.searchProcessInfo(ctx, metadata, true)
		}
	}
	invocation.View().DNSRouter().ExchangeAsync(ctx, message, options, finished)
}

func (r *RuntimeDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	lease, err := r.admission.Acquire()
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	return lease.View().DNSRouter().Lookup(adapter.ContextWithRuntimeLease(ctx, lease), domain, options)
}

func (r *RuntimeDNSRouter) ClearCache() {
	lease, err := r.admission.Acquire()
	if err != nil {
		return
	}
	defer lease.Release()
	lease.View().DNSRouter().ClearCache()
}

func (r *RuntimeDNSRouter) LookupReverseMapping(ip netip.Addr) (string, bool) {
	lease, err := r.admission.Acquire()
	if err != nil {
		return "", false
	}
	defer lease.Release()
	return lease.View().DNSRouter().LookupReverseMapping(ip)
}

func (r *RuntimeDNSRouter) LookupECHPublicName(domain string) string {
	lease, err := r.admission.Acquire()
	if err != nil {
		return ""
	}
	defer lease.Release()
	return lease.View().DNSRouter().LookupECHPublicName(domain)
}

func (r *RuntimeDNSRouter) ResetNetwork() {
	lease, err := r.admission.Acquire()
	if err != nil {
		return
	}
	defer lease.Release()
	// A reused leaf's constructor manager can predate late-bound transports.
	for _, transport := range lease.View().DNSTransportManager().Transports() {
		transport.Reset()
	}
}

func (r *RuntimeDNSRouter) HasResolverPolicy(id string) bool {
	lease, err := r.admission.Acquire()
	if err != nil {
		return false
	}
	defer lease.Release()
	policy, ok := lease.View().DNSRouter().(interface{ HasResolverPolicy(string) bool })
	return ok && policy.HasResolverPolicy(id)
}

var _ adapter.DNSRouter = (*RuntimeDNSRouter)(nil)

// RuntimeDialDNSRouter is what outbound dialers capture instead of a DNS leaf,
// so DNS rule and platform changes do not rebuild them. A call carrying a
// routing continuation resolves in that admitted view's leaf, as the leaf it
// replaced did; other calls admit current. Until the preparing graph is
// published or aborted, its candidate leaf answers, including constructor
// resolver-policy validation.
type RuntimeDialDNSRouter struct {
	RuntimeDNSRouter
	candidate        atomic.Pointer[D.Router]
	candidateTimeout func() time.Duration
}

func NewRuntimeDialDNSRouter(admission adapter.RuntimeAdmission, candidate *D.Router, candidateTimeout func() time.Duration) *RuntimeDialDNSRouter {
	r := &RuntimeDialDNSRouter{RuntimeDNSRouter: RuntimeDNSRouter{admission: admission}, candidateTimeout: candidateTimeout}
	r.candidate.Store(candidate)
	return r
}

// ReleaseCandidate drops the preparing leaf so reused dialers do not retain it.
func (r *RuntimeDialDNSRouter) ReleaseCandidate() { r.candidate.Store(nil) }

func (r *RuntimeDialDNSRouter) leaf(ctx context.Context) (context.Context, adapter.DNSRouter) {
	if candidate := r.candidate.Load(); candidate != nil {
		return adapter.ContextWithRuntimePreparationDNSQueryTimeout(ctx, r.candidateTimeout), candidate
	}
	if lease, ok := adapter.RuntimeLeaseFromContext(ctx); ok {
		return ctx, lease.View().DNSRouter()
	}
	return ctx, nil
}

func (r *RuntimeDialDNSRouter) Exchange(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions) (*dns.Msg, error) {
	if ctx, leaf := r.leaf(ctx); leaf != nil {
		return leaf.Exchange(ctx, message, options)
	}
	return r.RuntimeDNSRouter.Exchange(ctx, message, options)
}

func (r *RuntimeDialDNSRouter) ExchangeAsync(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions, callback func(*dns.Msg, error)) {
	if ctx, leaf := r.leaf(ctx); leaf != nil {
		leaf.ExchangeAsync(ctx, message, options, callback)
		return
	}
	r.RuntimeDNSRouter.ExchangeAsync(ctx, message, options, callback)
}

func (r *RuntimeDialDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if ctx, leaf := r.leaf(ctx); leaf != nil {
		return leaf.Lookup(ctx, domain, options)
	}
	return r.RuntimeDNSRouter.Lookup(ctx, domain, options)
}

func (r *RuntimeDialDNSRouter) HasResolverPolicy(id string) bool {
	if candidate := r.candidate.Load(); candidate != nil {
		return candidate.HasResolverPolicy(id)
	}
	return r.RuntimeDNSRouter.HasResolverPolicy(id)
}

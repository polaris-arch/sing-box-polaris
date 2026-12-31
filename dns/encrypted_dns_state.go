package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"

	mDNS "github.com/miekg/dns"
)

const (
	encryptedDNSUnobserved int32 = iota
	encryptedDNSHealthy
	encryptedDNSFailed
	encryptedDNSTemporaryFakeIP
)

const (
	encryptedAttempt uint32 = 1 << iota
	encryptedAnswer
	encryptedFailure
	fallbackAnswer
)

type encryptedDNSState struct {
	sequence atomic.Uint64
	mu       sync.Mutex
	graph    adapter.RuntimeRevision
	observed uint64
	state    int32
	proxyTag string
}

type encryptedDNSQueryKey struct{}

type encryptedDNSPolicyCandidateKey struct{}

type encryptedDNSPolicyCandidate struct {
	query    *encryptedDNSQuery
	awaiting atomic.Bool
}

type encryptedDNSProxyKey struct{}

type encryptedDNSProxyObservation struct {
	query *encryptedDNSQuery
	tag   string
	flags atomic.Uint32
}

// A logical query collects only the coarse outcomes of its physical attempts.
// It publishes once at the Router boundary, after any race or fallback.
type encryptedDNSQuery struct {
	router     *Router
	graph      adapter.RuntimeRevision
	seq        uint64
	flags      atomic.Uint32
	proxyTag   string
	proxyState int32
}

func (r *Router) observeEncryptedDNS(ctx context.Context) (context.Context, *encryptedDNSQuery) {
	var graph adapter.RuntimeRevision
	if lease, ok := adapter.RuntimeLeaseFromContext(ctx); ok {
		view := lease.View()
		if view.DNSRouter() != r {
			return withoutEncryptedDNSQuery(ctx), nil
		}
		graph = view.Identity()
	} else if r.admission != nil || adapter.IsRuntimePreparation(ctx) {
		return withoutEncryptedDNSQuery(ctx), nil
	}
	query := &encryptedDNSQuery{router: r, graph: graph, seq: r.encryptedDNS.sequence.Add(1)}
	return context.WithValue(ctx, encryptedDNSQueryKey{}, query), query
}

func (r *Router) observeForegroundEncryptedDNS(ctx context.Context) (context.Context, *encryptedDNSQuery) {
	// A resolver's own bootstrap lookup must not publish ahead of the client
	// query. The typed nil set by withoutEncryptedDNSQuery also covers deeper dials.
	if ctx.Err() != nil || urltest.IsBackgroundProbe(ctx) || ctx.Value(encryptedDNSQueryKey{}) != nil {
		return withoutEncryptedDNSQuery(ctx), nil
	}
	return r.observeEncryptedDNS(ctx)
}

func encryptedDNSQueryFrom(ctx context.Context) *encryptedDNSQuery {
	query, _ := ctx.Value(encryptedDNSQueryKey{}).(*encryptedDNSQuery)
	return query
}

func withoutEncryptedDNSQuery(ctx context.Context) context.Context {
	if encryptedDNSQueryFrom(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, encryptedDNSQueryKey{}, (*encryptedDNSQuery)(nil))
}

// The explicit fallback path tracks the physical resolver separately from
// other attempts made during the same logical query.
func observeProxyEncryptedDNS(ctx context.Context, policy string) context.Context {
	query := encryptedDNSQueryFrom(ctx)
	if query == nil || policy == "" {
		return ctx
	}
	return context.WithValue(ctx, encryptedDNSProxyKey{}, &encryptedDNSProxyObservation{query: query, tag: policy})
}

func encryptedDNSProxyFrom(ctx context.Context, query *encryptedDNSQuery) *encryptedDNSProxyObservation {
	proxy, _ := ctx.Value(encryptedDNSProxyKey{}).(*encryptedDNSProxyObservation)
	if proxy == nil || proxy.query != query {
		return nil
	}
	return proxy
}

// The Router calls these at its final selection boundary. A pending state
// becomes visible only when publish receives an answer it can return.
func recordTemporaryFakeIP(ctx context.Context, policy string, response *mDNS.Msg) {
	query := encryptedDNSQueryFrom(ctx)
	proxy := encryptedDNSProxyFrom(ctx, query)
	if proxy == nil || proxy.tag != policy || proxy.flags.Load()&(encryptedFailure|encryptedAnswer) != encryptedFailure ||
		response == nil || response.Rcode != mDNS.RcodeSuccess {
		return
	}
	for _, answer := range response.Answer {
		switch answer.(type) {
		case *mDNS.A, *mDNS.AAAA:
			query.proxyTag, query.proxyState = policy, encryptedDNSTemporaryFakeIP
			return
		}
	}
}

func recordProxyEncryptedDNSResult(ctx context.Context, policy string, response *mDNS.Msg) {
	query := encryptedDNSQueryFrom(ctx)
	proxy := encryptedDNSProxyFrom(ctx, query)
	if proxy != nil && proxy.tag == policy {
		proxy.recordSelectedResult(response)
	}
}

func (p *encryptedDNSProxyObservation) recordSelectedResult(response *mDNS.Msg) {
	if p != nil && p.flags.Load()&encryptedAnswer != 0 && usableDNSResponse(response, nil) {
		p.query.proxyTag, p.query.proxyState = p.tag, encryptedDNSHealthy
	}
}

func beginEncryptedDNSAttempt(ctx context.Context, transport adapter.DNSTransport) (*encryptedDNSQuery, bool) {
	query := encryptedDNSQueryFrom(ctx)
	if query == nil || ctx.Err() != nil {
		return nil, false
	}
	if _, policy := transport.(*dnsPolicyTransport); policy {
		return nil, false
	}
	switch transport.Type() {
	case C.DNSTypeTLS, C.DNSTypeHTTPS, C.DNSTypeHTTP3, C.DNSTypeQUIC:
		if dnsPolicyDeadlineExpired(ctx) {
			return nil, false
		}
		query.flags.Or(encryptedAttempt)
		if candidate := encryptedDNSCandidateFrom(ctx, query); candidate != nil {
			candidate.awaiting.Store(true)
		}
		return query, true
	case C.DNSTypeFakeIP:
		return nil, false
	default:
		return query, false
	}
}

func (q *encryptedDNSQuery) record(ctx context.Context, encrypted bool, response *mDNS.Msg, err error) {
	if q == nil {
		return
	}
	if budget := dnsPolicyBudgetFrom(ctx); budget != nil {
		candidate := encryptedDNSCandidateFrom(ctx, q)
		if observedDNSPolicyDeadline(ctx, budget) {
			// Evaluated candidates may complete after the policy has returned.
			// Its final decision reads whether the candidate was still awaiting.
			if encrypted && candidate == nil {
				q.recordEncryptedOutcome(ctx, encryptedFailure)
			}
			return
		}
		if candidate != nil {
			defer candidate.awaiting.Store(false)
		}
		if budget.parent.Err() != nil {
			return
		}
	}
	if errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled || errors.Is(err, net.ErrClosed) {
		return
	}
	if usableDNSResponse(response, err) {
		if encrypted {
			q.recordEncryptedOutcome(ctx, encryptedAnswer)
		} else {
			q.flags.Or(fallbackAnswer)
		}
	} else if encrypted {
		q.recordEncryptedOutcome(ctx, encryptedFailure)
	}
}

func (q *encryptedDNSQuery) recordEncryptedOutcome(ctx context.Context, outcome uint32) {
	q.flags.Or(outcome)
	if proxy := encryptedDNSProxyFrom(ctx, q); proxy != nil {
		tag, _ := adapter.DNSTransportTagFromContext(ctx)
		if tag == proxy.tag {
			proxy.flags.Or(outcome)
		}
	}
}

func encryptedDNSCandidateFrom(ctx context.Context, query *encryptedDNSQuery) *encryptedDNSPolicyCandidate {
	candidate, _ := ctx.Value(encryptedDNSPolicyCandidateKey{}).(*encryptedDNSPolicyCandidate)
	if candidate == nil || candidate.query != query {
		return nil
	}
	return candidate
}

func observedDNSPolicyDeadline(ctx context.Context, budget *dnsPolicyBudget) bool {
	return budget.parent.Err() == nil &&
		(ctx.Err() == nil || errors.Is(context.Cause(ctx), errDNSPolicyBudget)) &&
		dnsPolicyDeadlineExpired(ctx)
}

func recordEncryptedDNSPolicyTimeout(ctx context.Context, futures ...*dnsEvaluatedFuture) {
	query := encryptedDNSQueryFrom(ctx)
	budget := dnsPolicyBudgetFrom(ctx)
	if query == nil || budget == nil || !observedDNSPolicyDeadline(ctx, budget) {
		return
	}
	for _, future := range futures {
		if future.encryptedDNS.query == query && future.encryptedDNS.awaiting.Load() {
			query.flags.Or(encryptedFailure)
			return
		}
	}
}

func usableDNSResponse(response *mDNS.Msg, err error) bool {
	return err == nil && response != nil && (response.Rcode == mDNS.RcodeSuccess || response.Rcode == mDNS.RcodeNameError)
}

func usableDNSLookup(err error) bool {
	return err == nil || errors.Is(err, RcodeNameError) || errors.Is(err, errDNSLookupEmpty)
}

func (q *encryptedDNSQuery) publish(ctx context.Context, usable, suppressFailure bool) {
	if q == nil || ctx.Err() != nil {
		return
	}
	flags := q.flags.Load()
	if flags&encryptedAttempt == 0 {
		return
	}
	state := encryptedDNSUnobserved
	switch {
	case usable && q.proxyState == encryptedDNSTemporaryFakeIP:
		state = encryptedDNSTemporaryFakeIP
	case flags&encryptedAnswer != 0, usable && flags&(encryptedFailure|fallbackAnswer) != 0:
		state = encryptedDNSHealthy
	case !suppressFailure && flags&encryptedFailure != 0:
		state = encryptedDNSFailed
	default:
		return
	}
	health := &q.router.encryptedDNS
	health.mu.Lock()
	defer health.mu.Unlock()
	// A reused leaf may finish a previous revision after it serves the new one.
	if q.graph.Revision < health.graph.Revision || q.seq <= health.observed {
		return
	}
	if q.graph == health.graph && health.state == encryptedDNSTemporaryFakeIP &&
		state != encryptedDNSTemporaryFakeIP &&
		!(usable && q.proxyState == encryptedDNSHealthy && q.proxyTag == health.proxyTag) {
		return
	}
	health.graph, health.observed, health.state = q.graph, q.seq, state
	health.proxyTag = ""
	if state == encryptedDNSTemporaryFakeIP {
		health.proxyTag = q.proxyTag
	}
}

// EncryptedDNSState returns the most recent observation belonging to graph.
func (r *Router) EncryptedDNSState(graph adapter.RuntimeRevision) int32 {
	health := &r.encryptedDNS
	health.mu.Lock()
	defer health.mu.Unlock()
	if health.graph != graph {
		return encryptedDNSUnobserved
	}
	return health.state
}

package dns

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// Only a final client route owns a fallback. Dial-time lookups and policy
// candidates must never get a synthetic address or start an extra DNS race.
func clientFallback(action *R.RuleActionDNSRoute, client bool) string {
	if !client {
		return ""
	}
	return action.FallbackServer
}

func (r *Router) dnsDestinationOutbound(ctx context.Context, metadata *adapter.InboundContext) string {
	router := r.ruleSetRouter(ctx)
	if router == nil {
		router = service.FromContext[adapter.Router](r.ctx)
	}
	if classifier, ok := router.(interface {
		DNSFallbackOutbound(*adapter.InboundContext) string
	}); ok {
		return classifier.DNSFallbackOutbound(metadata)
	}
	return ""
}

func (p *dnsPendingExchange) observeResolver(ctx context.Context) context.Context {
	if p.fallback != "" {
		return observeProxyEncryptedDNS(ctx, p.transport.Tag())
	}
	if !p.clientQuery {
		return ctx
	}
	return observeClientDNSResolver(ctx, p.transport)
}

// The selected resolver may also serve queries without a FakeIP fallback rule.
func observeClientDNSResolver(ctx context.Context, transport adapter.DNSTransport) context.Context {
	metadata := adapter.ContextFrom(ctx)
	if metadata.InboundType != C.TypeTun || metadata.NetworkCanary {
		return ctx
	}
	switch transport.Type() {
	case C.DNSTypeHTTPS, C.DNSTypeHTTP3, C.DNSTypeTLS, C.DNSTypeQUIC:
		return observeProxyEncryptedDNS(ctx, transport.Tag())
	default:
		return ctx
	}
}

// Consult the traffic decision of this exact runtime revision only after
// an encrypted lookup fails. A DNS tag alone does not prove the traffic path.
func (r *Router) addressFallback(ctx context.Context, message *mDNS.Msg, p *dnsPendingExchange, response *mDNS.Msg, err error) (adapter.DNSTransport, adapter.DNSQueryOptions) {
	var options adapter.DNSQueryOptions
	if ctx.Err() != nil {
		return nil, options
	}
	if usableDNSResponse(response, err) {
		recordProxyEncryptedDNSResult(ctx, p.transport.Tag(), response)
		return nil, options
	}
	if p.fallback == "" || !(isDNSTransportFailure(err) || (err == nil && response != nil && response.Rcode == mDNS.RcodeServerFailure)) {
		return nil, options
	}
	switch p.transport.Type() {
	case C.DNSTypeHTTPS, C.DNSTypeHTTP3, C.DNSTypeTLS, C.DNSTypeQUIC:
	default:
		return nil, options
	}
	metadata := adapter.ContextFrom(ctx)
	if metadata.InboundType != C.TypeTun || message.Question[0].Qclass != mDNS.ClassINET || metadata.NetworkCanary {
		return nil, options
	}
	backup, ok := r.transports(ctx).Transport(p.fallback)
	if !ok {
		return nil, options
	}
	kind := r.dnsDestinationOutbound(ctx, metadata)
	options = r.finalizeExchangeOptions(p.options)
	options.RemoveClientSubnet = true
	switch backup.Type() {
	case C.DNSTypeFakeIP:
		// Only these outbounds can carry a domain to the peer. IP tunnels
		// would need the same failed local lookup again on the first dial.
		switch kind {
		case C.TypeSOCKS, C.TypeHTTP, C.TypeShadowsocks, C.TypeSnell, C.TypeVMess,
			C.TypeTrojan, C.TypeNaive, C.TypeHysteria, C.TypeTor, C.TypeSSH, C.TypeAnyTLS,
			C.TypeVLESS, C.TypeTUIC, C.TypeHysteria2:
		default:
			return nil, options
		}
		if metadata.QueryType != mDNS.TypeA && metadata.QueryType != mDNS.TypeAAAA {
			return nil, options
		}
		ttl := uint32(60)
		options.RewriteTTL = &ttl
		options.DisableCache = true
	case C.DNSTypeLocal, C.DNSTypeUDP:
		if kind != C.TypeDirect {
			return nil, options
		}
	default:
		return nil, options
	}
	return backup, options
}

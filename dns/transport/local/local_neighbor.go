package local

import (
	"context"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	E "github.com/sagernet/sing/common/exceptions"

	mDNS "github.com/miekg/dns"
)

var _ adapter.DNSTransportWithNeighborLookup = (*Transport)(nil)

// LookupNeighbor reads only the existing neighbor view. This optional lookup
// has no hosts, multicast, or upstream fallback.
func (t *Transport) LookupNeighbor(ctx context.Context, domain string) []netip.Addr {
	ctx, release, err := t.work.Operation(ctx, t.runtimeResource)
	if err != nil {
		return nil
	}
	defer release()
	if ctx.Err() != nil {
		return nil
	}
	return t.preferredResolver.neighborAddresses(mDNS.CanonicalName(domain))
}

func buildNeighborMatchers(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	var suffixes []string
	for _, domain := range domains {
		if !strings.HasPrefix(domain, ".") {
			return nil, E.New("neighbor_domain entry must start with '.': ", domain)
		}
		suffixes = append(suffixes, mDNS.CanonicalName(domain))
	}
	return suffixes, nil
}

func (r *PreferredDomainResolver) lookupNeighbor(message *mDNS.Msg) *mDNS.Msg {
	question := message.Question[0]
	if question.Qtype != mDNS.TypeA && question.Qtype != mDNS.TypeAAAA {
		return nil
	}
	addresses := r.neighborAddresses(mDNS.CanonicalName(question.Name))
	if len(addresses) == 0 {
		return nil
	}
	return dns.FixedResponse(message.Id, question, addresses, C.DefaultDNSTTL)
}

func (r *PreferredDomainResolver) neighborAddresses(domain string) []netip.Addr {
	if r.neighborResolver == nil || len(r.neighborSuffixes) == 0 {
		return nil
	}
	host := extractNeighborHost(domain, r.neighborSuffixes)
	if host == "" {
		return nil
	}
	return r.neighborResolver.LookupAddresses(host)
}

func (r *PreferredDomainResolver) hasNeighborHost(domain string) bool {
	return len(r.neighborAddresses(domain)) > 0
}

func extractNeighborHost(canonical string, suffixes []string) string {
	for _, suffix := range suffixes {
		if !strings.HasSuffix(canonical, suffix) || len(canonical) <= len(suffix) {
			continue
		}
		host := canonical[:len(canonical)-len(suffix)]
		if !strings.ContainsRune(host, '.') {
			return host
		}
	}
	return ""
}

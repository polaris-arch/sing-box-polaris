package dns

import (
	"net/netip"
	"syscall"
	"testing"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type addressRoute struct {
	adapter.Router
	kind string
}

func (route addressRoute) DNSFallbackOutbound(*adapter.InboundContext) string { return route.kind }

func TestAddressFallback(t *testing.T) {
	for _, tc := range []struct {
		name, outbound, backup string
		qtype                  uint16
		rcode                  int
		want                   bool
	}{
		{"proxy A", C.TypeVLESS, C.DNSTypeFakeIP, mDNS.TypeA, 0, true},
		{"proxy AAAA", C.TypeVLESS, C.DNSTypeFakeIP, mDNS.TypeAAAA, 0, true},
		{"proxy never local", C.TypeVLESS, C.DNSTypeLocal, mDNS.TypeA, 0, false},
		{"proxy never lan", C.TypeVLESS, C.DNSTypeUDP, mDNS.TypeA, 0, false},
		{"direct system", C.TypeDirect, C.DNSTypeLocal, mDNS.TypeA, 0, true},
		{"direct lan", C.TypeDirect, C.DNSTypeUDP, mDNS.TypeA, 0, true},
		{"direct never fake", C.TypeDirect, C.DNSTypeFakeIP, mDNS.TypeA, 0, false},
		{"rejected", C.TypeBlock, C.DNSTypeFakeIP, mDNS.TypeA, 0, false},
		{"unresolved", "", C.DNSTypeLocal, mDNS.TypeA, 0, false},
		{"wireguard needs an IP", C.TypeWireGuard, C.DNSTypeFakeIP, mDNS.TypeA, 0, false},
		{"tailnet needs an IP", C.TypeTailscale, C.DNSTypeFakeIP, mDNS.TypeAAAA, 0, false},
		{"HTTPS record", C.TypeVLESS, C.DNSTypeFakeIP, mDNS.TypeHTTPS, 0, false},
		{"negative", C.TypeVLESS, C.DNSTypeFakeIP, mDNS.TypeA, mDNS.RcodeNameError, false},
		{"refusal", C.TypeVLESS, C.DNSTypeFakeIP, mDNS.TypeA, mDNS.RcodeRefused, false},
		{"server failure", C.TypeVLESS, C.DNSTypeFakeIP, mDNS.TypeA, mDNS.RcodeServerFailure, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := netip.MustParseAddr("198.18.0.8")
			if tc.qtype == mDNS.TypeAAAA {
				address = netip.MustParseAddr("2001:2::23")
			}
			primary := &fakeDNSTransport{tag: "upstream", address: address, rcode: tc.rcode, immediate: true}
			if tc.rcode == 0 {
				primary.exchangeErr = syscall.ECONNREFUSED
			}
			backup := &fakeDNSTransport{tag: "backup", address: address, immediate: true}
			router := raceTestRouter(t, primary, backup)
			router.ctx = service.ContextWith[adapter.Router](router.ctx, addressRoute{kind: tc.outbound})
			manager := router.transport.(*fakeDNSTransportManager)
			manager.transports[primary.tag] = encryptedTestTransport{primary, C.DNSTypeHTTP3}
			manager.transports[backup.tag] = encryptedTestTransport{backup, tc.backup}
			rule := routeRule(primary.tag, false)
			rule.DefaultOptions.RouteOptions.FallbackServer = backup.tag
			router.rules = raceTestRules(t, []option.DNSRule{rule})
			ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun})
			query := func(async bool) (*mDNS.Msg, error) {
				q := new(mDNS.Msg).SetQuestion("test.example.", tc.qtype)
				if !async {
					return router.Exchange(ctx, q, adapter.DNSQueryOptions{})
				}
				done := make(chan struct{})
				var answer *mDNS.Msg
				var result error
				router.ExchangeAsync(ctx, q, adapter.DNSQueryOptions{}, func(resp *mDNS.Msg, err error) { answer, result = resp, err; close(done) })
				<-done
				return answer, result
			}
			for _, async := range []bool{false, true} {
				answer, err := query(async)
				if tc.want {
					require.NoError(t, err)
					require.Len(t, answer.Answer, 1)
					if tc.backup == C.DNSTypeFakeIP {
						require.EqualValues(t, 60, answer.Answer[0].Header().Ttl)
						require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(adapter.RuntimeRevision{}))
					} else {
						require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(adapter.RuntimeRevision{}))
					}
				} else if tc.rcode != 0 {
					require.NoError(t, err)
					require.Equal(t, tc.rcode, answer.Rcode)
				} else {
					require.ErrorIs(t, err, syscall.ECONNREFUSED)
				}
			}
			if !tc.want {
				require.Zero(t, backup.queryCount.Load())
				return
			}
			require.EqualValues(t, 2, backup.queryCount.Load())
			// The next healthy response must come from the original resolver.
			primary.exchangeErr = nil
			primary.rcode = 0
			answer, err := query(true)
			require.NoError(t, err)
			require.Len(t, answer.Answer, 1)
			require.EqualValues(t, 300, answer.Answer[0].Header().Ttl)
			require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(adapter.RuntimeRevision{}))
			require.EqualValues(t, 2, backup.queryCount.Load())
		})
	}
}

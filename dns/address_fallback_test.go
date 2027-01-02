package dns

import (
	"context"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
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
				return correctnessWire(t, router, ctx, q, adapter.DNSQueryOptions{}, async)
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

func TestAddressFallbackDistinguishesEmptyEndpointFromEmptyAnswer(t *testing.T) {
	for _, tc := range []struct {
		outbound, backup, address string
	}{
		{C.TypeDirect, C.DNSTypeLocal, "192.0.2.1"},
		{C.TypeVLESS, C.DNSTypeFakeIP, "198.18.0.8"},
	} {
		t.Run(tc.outbound, func(t *testing.T) {
			backup := &fakeDNSTransport{tag: "backup", address: netip.MustParseAddr(tc.address), immediate: true}
			router := raceTestRouter(t, backup)
			router.ctx = service.ContextWith[adapter.Router](router.ctx, addressRoute{kind: tc.outbound})
			manager := router.transport.(*fakeDNSTransportManager)
			manager.transports[backup.tag] = encryptedTestTransport{backup, tc.backup}
			empty := policyReply("bootstrap", 0, mDNS.RcodeSuccess)
			upstream := &policyTestTransport{tag: "encrypted", exchange: func(ctx context.Context, msg *mDNS.Msg) (*mDNS.Msg, error) {
				if msg.Question[0].Name == "nodata.example." {
					return FixedResponseStatus(msg, mDNS.RcodeSuccess), nil
				}
				_, err := router.Lookup(ctx, "resolver.example", adapter.DNSQueryOptions{Transport: empty, Strategy: C.DomainStrategyIPv4Only})
				return nil, err
			}}
			manager.transports[upstream.tag] = encryptedTestTransport{upstream, C.DNSTypeHTTPS}
			rule := routeRule(upstream.tag, false)
			rule.DefaultOptions.RouteOptions.FallbackServer = backup.tag
			router.rules = raceTestRules(t, []option.DNSRule{rule})
			ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun})
			for i, async := range []bool{false, true} {
				q := new(mDNS.Msg).SetQuestion("client.example.", mDNS.TypeA)
				answer, err := correctnessWire(t, router, ctx, q, adapter.DNSQueryOptions{}, async)
				require.NoError(t, err)
				require.Equal(t, backup.address, responseAddress(t, answer))
				if tc.backup == C.DNSTypeFakeIP {
					require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(adapter.RuntimeRevision{}))
				}

				q = new(mDNS.Msg).SetQuestion("nodata.example.", mDNS.TypeA)
				answer, err = correctnessWire(t, router, ctx, q, adapter.DNSQueryOptions{}, async)
				require.NoError(t, err)
				require.Empty(t, answer.Answer)
				require.EqualValues(t, i+1, backup.queryCount.Load())
				require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(adapter.RuntimeRevision{}))
			}
		})
	}
}

func TestAddressFallbackRecoveryFromSelectedResolver(t *testing.T) {
	const remote = "dns-remote"
	realAddress := netip.MustParseAddr("192.0.2.1")
	fakeAddress := netip.MustParseAddr("198.18.0.1")
	upstream := &fakeDNSTransport{tag: remote, address: realAddress, immediate: true}
	backup := &fakeDNSTransport{tag: "fakeip", address: fakeAddress, immediate: true}
	router := raceTestRouter(t, upstream, backup)
	router.client = refreshTestClient(t.Context(), nil)
	defer refreshTestDrain(t, router.client.(*Client))
	router.ctx = service.ContextWith[adapter.Router](router.ctx, addressRoute{kind: C.TypeVLESS})
	manager := router.transport.(*fakeDNSTransportManager)
	manager.transports[upstream.tag] = encryptedTestTransport{upstream, C.DNSTypeHTTPS}
	manager.transports[backup.tag] = encryptedTestTransport{backup, C.DNSTypeFakeIP}

	explicit := routeRule(remote, false)
	explicit.DefaultOptions.Domain = []string{"cached.example", "probe.example", "recovered.example"}
	fallback := routeRule(remote, false)
	fallback.DefaultOptions.RouteOptions.FallbackServer = backup.tag
	router.rules = raceTestRules(t, []option.DNSRule{explicit, fallback})

	ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun})
	query := func(ctx context.Context, name string) *mDNS.Msg {
		done := make(chan struct{})
		var response *mDNS.Msg
		var err error
		router.ExchangeAsync(ctx, new(mDNS.Msg).SetQuestion(name, mDNS.TypeA), adapter.DNSQueryOptions{}, func(answer *mDNS.Msg, exchangeErr error) {
			response, err = answer, exchangeErr
			close(done)
		})
		<-done
		require.NoError(t, err)
		return response
	}

	state := func() int32 { return router.EncryptedDNSState(adapter.RuntimeRevision{}) }
	require.Equal(t, realAddress, responseAddress(t, query(ctx, "cached.example.")))
	upstream.exchangeErr = syscall.ECONNREFUSED
	require.Equal(t, fakeAddress, responseAddress(t, query(ctx, "unavailable.example.")))
	require.Equal(t, encryptedDNSTemporaryFakeIP, state())

	upstream.exchangeErr = nil
	require.Equal(t, realAddress, responseAddress(t, query(ctx, "cached.example.")))
	require.EqualValues(t, 2, upstream.queryCount.Load())
	require.Equal(t, encryptedDNSTemporaryFakeIP, state())
	require.Equal(t, realAddress, responseAddress(t, query(urltest.ContextWithBackgroundProbe(ctx), "probe.example.")))
	require.Equal(t, encryptedDNSTemporaryFakeIP, state())

	require.Equal(t, realAddress, responseAddress(t, query(ctx, "recovered.example.")))
	require.Equal(t, encryptedDNSHealthy, state())
	require.EqualValues(t, 1, backup.queryCount.Load())
}

func TestAddressFallbackRecoveryFromFinalSelectedAnswer(t *testing.T) {
	for _, method := range []string{"final", "named", "anonymous", "racing"} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				remote := &fakeDNSTransport{tag: "encrypted", address: netip.MustParseAddr("192.0.2.1"), immediate: true}
				backup := &fakeDNSTransport{tag: "fakeip", address: netip.MustParseAddr("198.18.0.1"), immediate: true}
				other := &fakeDNSTransport{tag: "other", address: netip.MustParseAddr("192.0.2.2"), immediate: true}
				encrypted := encryptedTestTransport{remote, C.DNSTypeHTTPS}
				router := raceTestRouter(t, remote, backup, other)
				cache := new(correctnessCacheStore)
				client := refreshTestClient(t.Context(), cache)
				router.client = client
				defer refreshTestDrain(t, client)
				router.ctx = service.ContextWith[adapter.Router](router.ctx, addressRoute{kind: C.TypeVLESS})
				manager := router.transport.(*fakeDNSTransportManager)
				manager.transports[remote.tag] = encrypted
				manager.transports[backup.tag] = encryptedTestTransport{backup, C.DNSTypeFakeIP}
				manager.defaultTransport = encrypted

				fallback := routeRule(remote.tag, false)
				fallback.DefaultOptions.Domain = []string{"unavailable.example"}
				fallback.DefaultOptions.RouteOptions.FallbackServer = backup.tag
				rules := []option.DNSRule{fallback}
				if method != "final" {
					tag := "evaluated"
					if method == "anonymous" {
						tag = ""
					}
					selectOther := routeRule(other.tag, false)
					selectOther.DefaultOptions.Domain = []string{"loser.example"}
					rules = append(rules, evaluateRule(remote.tag, tag, false), selectOther, respondRule(tag, method == "racing", true))
				}
				router.rules = raceTestRules(t, rules)

				ctx := adapter.WithContext(t.Context(), &adapter.InboundContext{InboundType: C.TypeTun})
				query := func(ctx context.Context, name string) netip.Addr {
					message := new(mDNS.Msg).SetQuestion(name, mDNS.TypeA)
					if method == "named" || method == "anonymous" {
						answer, err := router.Exchange(ctx, message, adapter.DNSQueryOptions{})
						require.NoError(t, err)
						return responseAddress(t, answer)
					}
					done := make(chan struct{})
					var answer *mDNS.Msg
					var err error
					router.ExchangeAsync(ctx, message, adapter.DNSQueryOptions{}, func(response *mDNS.Msg, exchangeErr error) {
						answer, err = response, exchangeErr
						close(done)
					})
					<-done
					require.NoError(t, err)
					return responseAddress(t, answer)
				}
				state := func() int32 { return router.EncryptedDNSState(adapter.RuntimeRevision{}) }

				remote.exchangeErr = syscall.ECONNREFUSED
				require.Equal(t, backup.address, query(ctx, "unavailable.example."))
				require.Equal(t, encryptedDNSTemporaryFakeIP, state())
				remote.exchangeErr = nil

				if method != "final" {
					require.Equal(t, other.address, query(ctx, "loser.example."))
					require.EqualValues(t, 2, remote.queryCount.Load(), "the evaluated resolver answered but its response was unused")
					require.Equal(t, encryptedDNSTemporaryFakeIP, state())
				}
				stale := new(mDNS.Msg).SetQuestion("stale.example.", mDNS.TypeA)
				refreshTestStale(t, client, cache, encrypted, stale)
				before := remote.queryCount.Load()
				require.Equal(t, remote.address, query(ctx, "stale.example."))
				synctest.Wait()
				require.EqualValues(t, before+1, remote.queryCount.Load(), "the stale answer was refreshed in the background")
				require.Equal(t, encryptedDNSTemporaryFakeIP, state())
				require.Equal(t, remote.address, query(ctx, "stale.example."))
				require.EqualValues(t, before+1, remote.queryCount.Load(), "the refreshed answer was served from cache")
				require.Equal(t, encryptedDNSTemporaryFakeIP, state())
				require.Equal(t, remote.address, query(urltest.ContextWithBackgroundProbe(ctx), "probe.example."))
				require.Equal(t, encryptedDNSTemporaryFakeIP, state())
				require.Equal(t, remote.address, query(ctx, "recovered.example."))
				require.Equal(t, encryptedDNSHealthy, state())
				require.EqualValues(t, 1, backup.queryCount.Load())
			})
		})
	}
}

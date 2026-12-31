package dns

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type encryptedTestTransport struct {
	adapter.DNSTransport
	kind string
}

func (t encryptedTestTransport) Type() string { return t.kind }

func TestEncryptedDNSStateRequiresActualExchange(t *testing.T) {
	router := raceTestRouter(t)
	router.client = refreshTestClient(t.Context(), nil)
	defer refreshTestDrain(t, router.client.(*Client))
	graph := adapter.RuntimeRevision{}
	upstream := &fakeDNSTransport{tag: "encrypted", address: netip.MustParseAddr("192.0.2.1")}
	options := adapter.DNSQueryOptions{Transport: encryptedTestTransport{upstream, C.DNSTypeHTTP3}}
	query := func(name string) error {
		_, err := router.Exchange(t.Context(), new(mDNS.Msg).SetQuestion(name, mDNS.TypeA), options)
		return err
	}
	require.Equal(t, encryptedDNSUnobserved, router.EncryptedDNSState(graph))
	require.NoError(t, query("cached.example."))
	require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(graph))

	upstream.exchangeErr = errors.New("upstream failed")
	require.ErrorIs(t, query("uncached.example."), upstream.exchangeErr)
	require.Equal(t, encryptedDNSFailed, router.EncryptedDNSState(graph))
	require.NoError(t, query("cached.example."))
	require.EqualValues(t, 2, upstream.queryCount.Load())
	require.Equal(t, encryptedDNSFailed, router.EncryptedDNSState(graph))

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := router.Exchange(cancelled, correctnessQuestion(mDNS.TypeA), options)
	require.ErrorIs(t, err, context.Canceled)
	require.EqualValues(t, 2, upstream.queryCount.Load())
	require.Equal(t, encryptedDNSFailed, router.EncryptedDNSState(graph))

	upstream.exchangeErr, upstream.rcode = nil, mDNS.RcodeNameError
	_, err = router.Lookup(t.Context(), "negative.example.", options)
	require.Error(t, err)
	require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(graph))
}

func TestEncryptedDNSStateTemporaryFakeIPRequiresSelectedAddressAnswer(t *testing.T) {
	const remote = "dns-remote"
	for _, test := range []struct {
		name     string
		resolver string
		address  string
		usable   bool
		want     int32
	}{
		{"A", remote, "198.18.0.1", true, encryptedDNSTemporaryFakeIP},
		{"AAAA", remote, "fd00::1", true, encryptedDNSTemporaryFakeIP},
		{"no address", remote, "", true, encryptedDNSHealthy},
		{"failed protection", remote, "198.18.0.1", false, encryptedDNSFailed},
		{"unrelated failure", "bootstrap", "198.18.0.1", true, encryptedDNSHealthy},
	} {
		t.Run(test.name, func(t *testing.T) {
			router := raceTestRouter(t)
			ctx, query := router.observeForegroundEncryptedDNS(t.Context())
			ctx = observeProxyEncryptedDNS(ctx, remote)
			failure := errors.New("upstream failed")
			upstream := encryptedTestTransport{&fakeDNSTransport{tag: test.resolver, exchangeErr: failure}, C.DNSTypeHTTPS}
			var addresses []netip.Addr
			qtype := uint16(mDNS.TypeA)
			if test.address != "" {
				address := netip.MustParseAddr(test.address)
				addresses = append(addresses, address)
				if address.Is6() {
					qtype = mDNS.TypeAAAA
				}
			}
			request := correctnessQuestion(qtype)
			_, err := router.client.Exchange(ctx, upstream, request, adapter.DNSQueryOptions{}, nil)
			require.ErrorIs(t, err, failure)
			recordTemporaryFakeIP(ctx, remote, FixedResponse(request.Id, request.Question[0], addresses, 1))
			query.publish(t.Context(), test.usable, false)
			require.Equal(t, test.want, router.EncryptedDNSState(adapter.RuntimeRevision{}))
		})
	}
}

func TestEncryptedDNSStateTemporaryFakeIPRequiresSameResolverRecovery(t *testing.T) {
	const remote = "dns-remote"
	router := raceTestRouter(t)
	router.client = refreshTestClient(t.Context(), nil)
	defer refreshTestDrain(t, router.client.(*Client))
	graph := adapter.RuntimeRevision{}
	failure := errors.New("upstream failed")
	upstream := &fakeDNSTransport{tag: remote, address: netip.MustParseAddr("192.0.2.1")}
	encrypted := encryptedTestTransport{upstream, C.DNSTypeQUIC}
	bootstrap := encryptedTestTransport{&fakeDNSTransport{tag: "bootstrap", address: upstream.address}, C.DNSTypeTLS}
	system := &fakeDNSTransport{tag: "system", address: upstream.address}
	startQuery := func(tag string) (context.Context, *encryptedDNSQuery) {
		ctx, query := router.observeForegroundEncryptedDNS(t.Context())
		return observeProxyEncryptedDNS(ctx, tag), query
	}
	options := adapter.DNSQueryOptions{}
	cached := new(mDNS.Msg).SetQuestion("cached.example.", mDNS.TypeA)
	ctx, initial := startQuery(remote)
	answer, err := router.client.Exchange(ctx, encrypted, cached, options, nil)
	require.NoError(t, err)
	recordProxyEncryptedDNSResult(ctx, remote, answer)
	initial.publish(t.Context(), true, false)
	require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(graph))

	olderCtx, older := startQuery(remote)
	request := correctnessQuestion(mDNS.TypeA)
	ctx, temporary := startQuery(remote)
	// Resolving the upstream's own hostname succeeds via system DNS. It is
	// part of this client query, not a newer successful client request.
	failedBootstrap := encryptedTestTransport{&fakeDNSTransport{tag: bootstrap.Tag(), exchangeErr: HTTPStatusError(503)}, C.DNSTypeTLS}
	addresses, err := router.Lookup(ctx, "resolver.example", adapter.DNSQueryOptions{
		Transport: failedBootstrap, BootstrapFallback: system, Strategy: C.DomainStrategyIPv4Only,
	})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{system.address}, addresses)
	upstream.exchangeErr = failure
	_, err = router.client.Exchange(ctx, encrypted, request, options, nil)
	require.ErrorIs(t, err, failure)
	recordTemporaryFakeIP(ctx, remote, FixedResponse(request.Id, request.Question[0], []netip.Addr{netip.MustParseAddr("198.18.0.1")}, 1))
	temporary.publish(t.Context(), true, false)
	require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(graph))

	ctx, cachedQuery := startQuery(remote)
	answer, err = router.client.Exchange(ctx, encrypted, cached, options, nil)
	require.NoError(t, err)
	recordProxyEncryptedDNSResult(ctx, remote, answer)
	cachedQuery.publish(t.Context(), true, false)
	require.EqualValues(t, 2, upstream.queryCount.Load())
	require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(graph))

	ctx, otherPath := startQuery(bootstrap.Tag())
	answer, err = router.client.Exchange(ctx, bootstrap, request, options, nil)
	require.NoError(t, err)
	recordProxyEncryptedDNSResult(ctx, bootstrap.Tag(), answer)
	otherPath.publish(t.Context(), true, false)
	require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(graph))

	ctx, systemFallback := startQuery(remote)
	_, err = router.client.Exchange(ctx, encrypted, request, options, nil)
	require.ErrorIs(t, err, failure)
	_, err = router.client.Exchange(ctx, system, request, options, nil)
	require.NoError(t, err)
	systemFallback.publish(t.Context(), true, false)
	require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(graph))

	upstream.exchangeErr = nil
	answer, err = router.client.Exchange(olderCtx, encrypted, new(mDNS.Msg).SetQuestion("older.example.", mDNS.TypeA), options, nil)
	require.NoError(t, err)
	recordProxyEncryptedDNSResult(olderCtx, remote, answer)
	older.publish(t.Context(), true, false)
	require.Equal(t, encryptedDNSTemporaryFakeIP, router.EncryptedDNSState(graph))

	ctx, recovered := startQuery(remote)
	answer, err = router.client.Exchange(ctx, encrypted, request, options, nil)
	require.NoError(t, err)
	recordProxyEncryptedDNSResult(ctx, remote, answer)
	recovered.publish(t.Context(), true, false)
	require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(graph))
}

func TestEncryptedDNSStateFollowsFinalRoutingOutcome(t *testing.T) {
	for _, test := range []struct {
		name string
		mode string
		want int32
	}{
		{"race winner", "race", encryptedDNSHealthy},
		{"final fallback", "fallback", encryptedDNSHealthy},
		{"final lookup fallback with no records", "no records", encryptedDNSHealthy},
		{"all real candidates failed", "failed", encryptedDNSFailed},
		{"policy only", "policy", encryptedDNSUnobserved},
	} {
		t.Run(test.name, func(t *testing.T) {
			fail := &fakeDNSTransport{tag: "fail", immediate: true, exchangeErr: errors.New("unreachable")}
			ok := &fakeDNSTransport{tag: "final", immediate: true, address: netip.MustParseAddr("192.0.2.1")}
			router := raceTestRouter(t, fail, ok)
			manager := router.transport.(*fakeDNSTransportManager)
			manager.transports[fail.tag] = encryptedTestTransport{fail, C.DNSTypeHTTPS}
			rules := []option.DNSRule{evaluateRule(fail.tag, "first", false)}
			switch test.mode {
			case "race":
				rules = append(rules, evaluateRule(ok.tag, "second", true), respondRule("first", true, true), respondRule("second", true, true))
			case "fallback":
				rules = append(rules, respondRule("first", false, true), routeRule(ok.tag, false))
			case "no records":
				manager.transports[ok.tag] = policyReply(ok.tag, 0, mDNS.RcodeSuccess)
				rules = append(rules, routeRule(ok.tag, false))
			case "failed":
				ok.rcode = mDNS.RcodeServerFailure
				manager.transports[ok.tag] = encryptedTestTransport{ok, C.DNSTypeQUIC}
				rules = append(rules, routeRule(ok.tag, false))
			case "policy":
				rules = []option.DNSRule{{
					Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultDNSRule{DNSRuleAction: option.DNSRuleAction{
						Action:            C.RuleActionTypePredefined,
						PredefinedOptions: option.DNSRouteActionPredefined{Rcode: new(option.DNSRCode(mDNS.RcodeServerFailure))},
					}},
				}}
			}
			router.rules = raceTestRules(t, rules)
			if test.mode == "no records" {
				_, err := router.Lookup(t.Context(), "empty.example.", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
				require.ErrorIs(t, err, errDNSLookupEmpty)
			} else {
				_, err := router.Exchange(t.Context(), correctnessQuestion(mDNS.TypeA), adapter.DNSQueryOptions{})
				require.NoError(t, err)
			}
			require.Equal(t, test.want, router.EncryptedDNSState(adapter.RuntimeRevision{}))
		})
	}
}

func TestEncryptedDNSStateIgnoresActualCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		router := raceTestRouter(t)
		entered := make(chan struct{})
		transport := encryptedTestTransport{&policyTestTransport{tag: "encrypted", exchange: func(ctx context.Context, _ *mDNS.Msg) (*mDNS.Msg, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}}, C.DNSTypeTLS}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		delivered := make(chan error, 1)
		router.ExchangeAsync(ctx, correctnessQuestion(mDNS.TypeA), adapter.DNSQueryOptions{Transport: transport}, func(_ *mDNS.Msg, err error) { delivered <- err })
		<-entered
		cancel()
		require.ErrorIs(t, <-delivered, context.Canceled)
		require.Equal(t, encryptedDNSUnobserved, router.EncryptedDNSState(adapter.RuntimeRevision{}))
	})
}

func TestEncryptedDNSStateNamedPolicyBudget(t *testing.T) {
	for _, test := range []struct {
		name      string
		evaluate  bool
		parentEnd string
		want      int32
	}{
		{"direct route policy timeout", false, "", encryptedDNSFailed},
		{"evaluated policy timeout before transport callback", true, "", encryptedDNSFailed},
		{"parent deadline", false, "deadline", encryptedDNSHealthy},
		{"parent cancellation", true, "cancel", encryptedDNSHealthy},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				entered, release := make(chan struct{}), make(chan struct{})
				defer close(release)
				upstream := &policyTestTransport{tag: "h3", exchange: func(ctx context.Context, request *mDNS.Msg) (*mDNS.Msg, error) {
					if request.Question[0].Name == "healthy.example." {
						return FixedResponse(request.Id, request.Question[0], []netip.Addr{netip.MustParseAddr("192.0.2.1")}, 60), nil
					}
					close(entered)
					<-ctx.Done()
					if test.evaluate {
						<-release
					}
					return nil, ctx.Err()
				}}
				rules := policyTestRules(t, []string{upstream.tag})
				if !test.evaluate {
					route := routeRule(upstream.tag, false)
					route.DefaultOptions.ResolverPolicy = new(testPolicyID)
					rules = append([]option.DNSRule{route}, rules[len(rules)-1])
				}
				router := policyRouter(t, rules, upstream)
				router.transport.(*fakeDNSTransportManager).transports[upstream.tag] = encryptedTestTransport{upstream, C.DNSTypeHTTP3}
				options := policyOptions(750 * time.Millisecond)
				_, err := router.Lookup(t.Context(), "healthy.example.", options)
				require.NoError(t, err)
				require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(adapter.RuntimeRevision{}))

				parent, cancelParent := context.WithCancel(t.Context())
				defer cancelParent()
				if test.parentEnd == "deadline" {
					var cancelDeadline context.CancelFunc
					parent, cancelDeadline = context.WithTimeout(parent, 500*time.Millisecond)
					defer cancelDeadline()
				}
				result := make(chan error, 1)
				go func() {
					_, err := router.Lookup(parent, "unanswered.example.", options)
					result <- err
				}()
				<-entered
				if test.parentEnd == "cancel" {
					cancelParent()
				}
				err = <-result
				require.Error(t, err)
				if test.parentEnd == "" {
					require.NoError(t, parent.Err())
				} else {
					require.ErrorIs(t, err, parent.Err())
				}
				require.Equal(t, test.want, router.EncryptedDNSState(adapter.RuntimeRevision{}))
				require.EqualValues(t, 2, upstream.calls.Load())
			})
		})
	}
}

func TestEncryptedDNSStateStaleRefreshCanOnlyRecover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := &correctnessCacheStore{}
		router := raceTestRouter(t)
		client := refreshTestClient(t.Context(), cache)
		router.client = client
		defer refreshTestDrain(t, client)
		failure := errors.New("upstream failed")
		upstream := &fakeDNSTransport{tag: "encrypted", exchangeErr: failure}
		transport := encryptedTestTransport{upstream, C.DNSTypeQUIC}
		options := adapter.DNSQueryOptions{Transport: transport}
		stale := new(mDNS.Msg).SetQuestion("stale.example.", mDNS.TypeA)
		refreshTestStale(t, client, cache, transport, stale)
		_, err := router.Exchange(t.Context(), stale, options)
		require.NoError(t, err)
		synctest.Wait()
		require.EqualValues(t, 1, upstream.queryCount.Load())
		require.Equal(t, encryptedDNSUnobserved, router.EncryptedDNSState(adapter.RuntimeRevision{}))

		_, err = router.Exchange(t.Context(), new(mDNS.Msg).SetQuestion("uncached.example.", mDNS.TypeA), options)
		require.ErrorIs(t, err, failure)
		require.Equal(t, encryptedDNSFailed, router.EncryptedDNSState(adapter.RuntimeRevision{}))
		upstream.exchangeErr, upstream.address = nil, netip.MustParseAddr("192.0.2.2")
		_, err = router.Exchange(t.Context(), stale, options)
		require.NoError(t, err)
		synctest.Wait()
		require.EqualValues(t, 3, upstream.queryCount.Load())
		require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(adapter.RuntimeRevision{}))
	})
}

type encryptedStateTestView struct {
	runtimeOwnershipView
	router *Router
}

func (v *encryptedStateTestView) DNSRouter() adapter.DNSRouter { return v.router }

func (*encryptedStateTestView) Router() adapter.Router { return nil }

func TestEncryptedDNSStateRejectsOlderCompletions(t *testing.T) {
	for _, hot := range []bool{false, true} {
		name := "same graph"
		if hot {
			name = "reused router after graph publication"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				router := raceTestRouter(t)
				store, err := runtimegraph.NewStore("passive-health")
				require.NoError(t, err)
				defer store.Seal()
				router.admission = store
				graph := adapter.RuntimeRevision{Incarnation: "passive-health", Revision: 1}
				publish := func(revision adapter.RuntimeRevision) {
					candidate, err := runtimegraph.NewGraph(&encryptedStateTestView{runtimeOwnershipView{identity: revision}, router}, nil)
					require.NoError(t, err)
					expected := revision
					expected.Revision--
					_, err = store.Publish(expected, candidate)
					require.NoError(t, err)
				}
				publish(graph)
				failed := errors.New("late failure")
				broken := encryptedTestTransport{&fakeDNSTransport{tag: "same-id", exchangeErr: failed}, C.DNSTypeTLS}
				_, err = router.Exchange(t.Context(), correctnessQuestion(mDNS.TypeA), adapter.DNSQueryOptions{Transport: broken})
				require.ErrorIs(t, err, failed)
				require.Equal(t, encryptedDNSFailed, router.EncryptedDNSState(graph))
				oldEntered, oldRelease := make(chan struct{}), make(chan struct{})
				delivered := make(chan error, 1)
				old := encryptedTestTransport{&policyTestTransport{tag: "same-id", exchange: func(context.Context, *mDNS.Msg) (*mDNS.Msg, error) {
					close(oldEntered)
					<-oldRelease
					return nil, failed
				}}, C.DNSTypeTLS}
				query := correctnessQuestion(mDNS.TypeA)
				router.ExchangeAsync(t.Context(), query, adapter.DNSQueryOptions{Transport: old}, func(_ *mDNS.Msg, err error) { delivered <- err })
				<-oldEntered
				if hot {
					graph.Revision++
					publish(graph)
					require.Equal(t, encryptedDNSUnobserved, router.EncryptedDNSState(graph))
				}
				newer := encryptedTestTransport{policyReply("same-id", 0, mDNS.RcodeSuccess, "192.0.2.2"), C.DNSTypeTLS}
				_, err = router.Exchange(t.Context(), query.Copy(), adapter.DNSQueryOptions{Transport: newer})
				require.NoError(t, err)
				require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(graph))
				close(oldRelease)
				require.ErrorIs(t, <-delivered, failed)
				require.Equal(t, encryptedDNSHealthy, router.EncryptedDNSState(graph))
			})
		})
	}
}

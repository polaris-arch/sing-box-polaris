package route

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

type dnsLeaf struct{ routeSelectionTestOutbound }

func (o *dnsLeaf) Type() string { return o.tag }

func fallbackRouter(t *testing.T, defaultTag string, rules string) *Router {
	t.Helper()
	direct, proxy := &dnsLeaf{}, &dnsLeaf{}
	direct.tag, proxy.tag = C.TypeDirect, C.TypeVLESS
	ssh := &dnsLeaf{}
	ssh.tag, ssh.tcpOnly = C.TypeSSH, true
	r := &Router{outbound: &referenceTestOutbounds{
		defaultTag: defaultTag, values: []adapter.Outbound{direct, proxy, ssh},
	}}
	var opts []option.Rule
	require.NoError(t, json.UnmarshalContext(t.Context(), []byte(rules), &opts))
	for _, opt := range opts {
		rule, err := R.NewRule(t.Context(), log.NewNOPFactory().Logger(), opt, true)
		require.NoError(t, err)
		r.rules = append(r.rules, rule)
	}
	return r
}

func TestDNSFallbackOutboundPreservesClientScope(t *testing.T) {
	r := fallbackRouter(t, C.TypeDirect, `[
        {"process_name":"tunnel-client","outbound":"vless"},
        {"domain":"split.example","network":"udp","outbound":"vless"},
        {"domain":"port.example","port":443,"outbound":"vless"}
    ]`)
	client := &adapter.InboundContext{InboundType: C.TypeTun, Domain: "site.example",
		ProcessInfo: &adapter.ConnectionOwner{ProcessPaths: []string{"/bin/tunnel-client"}}}
	require.Equal(t, C.TypeVLESS, r.DNSFallbackOutbound(client))
	client.ProcessInfo.ProcessPaths[0] = "/bin/other"
	require.Equal(t, C.TypeDirect, r.DNSFallbackOutbound(client))
	client.Domain = "split.example"
	require.Empty(t, r.DNSFallbackOutbound(client))
	client.Domain = "port.example"
	require.Empty(t, r.DNSFallbackOutbound(client))
	client.Domain = "other.example"
	client.ProcessInfo = nil
	require.Empty(t, r.DNSFallbackOutbound(client))
}

func TestDNSFallbackWithQUICBlocked(t *testing.T) {
	query := &adapter.InboundContext{InboundType: C.TypeTun, Domain: "site.example"}
	for name, rules := range map[string]string{
		"global": `[{"network":"udp","port":[443],"action":"reject"}]`,
		"smart":  `[{"network":"udp","port":[443],"domain":"site.example","action":"reject"},{"domain":"site.example","outbound":"vless"}]`,
		"paired": `[{"type":"logical","mode":"and","rules":[{"network":"udp","port":[443]},{"domain":"site.example"}],"action":"reject"},{"domain":"site.example","outbound":"vless"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			r := fallbackRouter(t, C.TypeVLESS, rules)
			require.Equal(t, C.TypeVLESS, r.DNSFallbackOutbound(query))
			flow := *query
			flow.Network, flow.Destination.Port = "udp", 443
			require.True(t, r.rules[0].Match(&flow))
			flow.ResetRuleCache()
			flow.Network = "tcp"
			require.False(t, r.rules[0].Match(&flow))
		})
	}
	for _, rules := range []string{
		`[{"domain":"site.example","action":"reject"}]`,
		`[{"network":"udp","port":443,"action":"reject","no_drop":true}]`,
		`[{"network":"udp","port":443,"action":"reject","method":"drop"}]`,
		`[{"network":"udp","port":443,"outbound":"direct"}]`,
		`[{"type":"logical","mode":"or","rules":[{"network":"udp","port":443},{"domain":"site.example"}],"action":"reject"}]`,
	} {
		require.Empty(t, fallbackRouter(t, C.TypeVLESS, rules).DNSFallbackOutbound(query))
	}
}

func TestDNSFallbackTCPOnlyProxy(t *testing.T) {
	query := &adapter.InboundContext{InboundType: C.TypeTun, Domain: "site.example"}
	r := fallbackRouter(t, C.TypeSSH, `[{"network":"udp","port":443,"action":"reject"}]`)
	require.Equal(t, C.TypeSSH, r.DNSFallbackOutbound(query))
	_, err := resolveOutbound(r.outbound.Default(), "udp")
	require.Error(t, err)
	split := fallbackRouter(t, C.TypeSSH, `[{"network":"udp","outbound":"direct"}]`)
	require.Empty(t, split.DNSFallbackOutbound(query))
}

func TestDNSFallbackDoesNotExposePossibleIPRoutes(t *testing.T) {
	query := &adapter.InboundContext{InboundType: C.TypeTun, Domain: "uncatalogued.example"}
	r := fallbackRouter(t, C.TypeDirect, `[{"domain":"known.example","outbound":"direct"}]`)
	ctx := service.ContextWith[adapter.Router](t.Context(), r)
	var data option.PlainRuleSetCompat
	require.NoError(t, json.UnmarshalContext(ctx, []byte(`{"version":3,"rules":[{"ip_cidr":["203.0.113.0/24"]}]}`), &data))
	logger := log.NewNOPFactory().Logger()
	set, err := R.NewLocalRuleSet(ctx, logger, "geoip-local", option.RuleSet{Type: C.RuleSetTypeInline, InlineOptions: data.Options})
	require.NoError(t, err)
	r.ruleSetMap = map[string]adapter.RuleSet{"geoip-local": set}
	var opts option.Rule
	require.NoError(t, json.UnmarshalContext(ctx, []byte(`{"rule_set":"geoip-local","outbound":"vless"}`), &opts))
	regional, err := R.NewRule(ctx, logger, opts, true)
	require.NoError(t, err)
	require.NoError(t, regional.Start())
	defer regional.Close()
	r.rules = append(r.rules, regional)
	require.Empty(t, r.DNSFallbackOutbound(query))
	known := *query
	known.Domain = "known.example"
	require.Equal(t, C.TypeDirect, r.DNSFallbackOutbound(&known))
	aaaa := *query
	aaaa.IPVersion = 6
	require.Equal(t, C.TypeDirect, r.DNSFallbackOutbound(&aaaa))
	a := *query
	a.IPVersion = 4
	require.Empty(t, r.DNSFallbackOutbound(&a))
	ipv6 := fallbackRouter(t, C.TypeDirect, `[{"ip_cidr":"2001:db8::/32","outbound":"vless"}]`)
	require.Equal(t, C.TypeDirect, ipv6.DNSFallbackOutbound(&a))
	require.Empty(t, ipv6.DNSFallbackOutbound(&aaaa))

	for _, rules := range []string{
		`[{"ip_cidr":"203.0.113.0/24","outbound":"vless"}]`,
		`[{"domain":"other.example","ip_cidr":"203.0.113.0/24","outbound":"vless"}]`,
		`[{"ip_cidr":"203.0.113.0/24","port":443,"outbound":"vless"}]`,
	} {
		require.Empty(t, fallbackRouter(t, C.TypeDirect, rules).DNSFallbackOutbound(query))
	}
	// Ordinary direct bootstrap exclusions cannot turn a proxy default into a local lookup.
	bootstrap := `[{"ip_cidr":"203.0.113.10/32","port":[53,443],"outbound":"direct"}]`
	require.Equal(t, C.TypeDirect, fallbackRouter(t, C.TypeDirect, bootstrap).DNSFallbackOutbound(query))
	require.Equal(t, C.TypeVLESS, fallbackRouter(t, C.TypeVLESS, bootstrap).DNSFallbackOutbound(query))
}

package route

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

type dnsLeaf struct{ routeSelectionTestOutbound }

func (o *dnsLeaf) Type() string { return o.tag }

func fallbackRouter(t *testing.T, defaultTag string, rules string) *Router {
	t.Helper()
	direct, proxy := &dnsLeaf{}, &dnsLeaf{}
	direct.tag, proxy.tag = C.TypeDirect, C.TypeVLESS
	r := &Router{outbound: &referenceTestOutbounds{
		defaultTag: defaultTag, values: []adapter.Outbound{direct, proxy},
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

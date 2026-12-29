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

func TestDNSFallbackOutboundPreservesClientScope(t *testing.T) {
	direct, proxy := &dnsLeaf{}, &dnsLeaf{}
	direct.tag, proxy.tag = C.TypeDirect, C.TypeVLESS
	r := &Router{outbound: &referenceTestOutbounds{
		defaultTag: direct.tag, values: []adapter.Outbound{direct, proxy},
	}}
	var opts []option.Rule
	require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`[
        {"process_name":"tunnel-client","outbound":"vless"},
        {"domain":"split.example","network":"udp","outbound":"vless"},
        {"domain":"port.example","port":443,"outbound":"vless"}
    ]`), &opts))
	for _, opt := range opts {
		rule, err := R.NewRule(t.Context(), log.NewNOPFactory().Logger(), opt, true)
		require.NoError(t, err)
		r.rules = append(r.rules, rule)
	}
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

package boxruntime

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/common/ipset"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/internal/runtimeconfig"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	protocolTun "github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/route"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/domain"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type runtimeNodeOptions struct {
	node         runtimegraph.DependencyNode
	service      *option.Service
	endpoint     *option.Endpoint
	inbound      *option.Inbound
	outbound     *option.Outbound
	naiveClient  string
	naiveOptions *option.NaiveOutboundOptions
	transport    *option.DNSServerOptions
	selectorDNS  bool
	dnsCache     bool
	ruleSet      *option.RuleSet
	provider     *option.CertificateProvider
	index        int
}

func runtimeCertificateProviderHTTPClient(value any) (*option.HTTPClientOptions, bool) {
	switch options := value.(type) {
	case *option.ACMECertificateProviderOptions:
		return options.HTTPClient, true
	case *option.CloudflareOriginCACertificateProviderOptions:
		return options.HTTPClient, true
	default:
		return nil, false
	}
}

func runtimeConfigNodes(ctx context.Context, options option.Options) ([]runtimegraph.DependencyNode, map[string]runtimeNodeOptions, error) {
	configs := make(map[string]runtimeNodeOptions)
	routeOptions := common.PtrValueOrDefault(options.Route)
	dnsOptions := common.PtrValueOrDefault(options.DNS)
	defaults, err := route.BuildNetworkOptions(routeOptions)
	if err != nil {
		return nil, nil, err
	}
	mark, err := runtimeAutoRedirectMark(ctx, options)
	if err != nil {
		return nil, nil, err
	}
	defaultsBytes, err := json.Marshal(struct {
		Defaults            any
		AutoRedirectMark    uint32
		AutoDetectInterface bool
	}{defaults, mark, routeOptions.AutoDetectInterface})
	if err != nil {
		return nil, nil, err
	}
	makeNode := func(name string, config any, dependencies []string, capturesDefaults bool) (runtimegraph.DependencyNode, error) {
		encoded, err := json.MarshalContext(ctx, config)
		if err != nil {
			return runtimegraph.DependencyNode{}, err
		}
		if capturesDefaults {
			encoded = append(append(encoded, '\n'), defaultsBytes...)
		}
		sort.Strings(dependencies)
		return runtimegraph.DependencyNode{Name: name, Fingerprint: runtimeDigest(encoded), Dependencies: dependencies}, nil
	}
	var sets, dnsSets, dnsDeps, transports, outbounds, inbounds []string
	var endpointDNS runtimeconfig.EndpointDNS
	// Inline provider HTTP clients are owned by the receiving HTTP manager.
	// Its fingerprint must include them, rather than merely retaining a provider
	// edge to an unchanged manager with stale captured detours/defaults.
	var providerHTTP []option.HTTPClientOptions
	var realmHTTP []option.HTTPClientOptions
	var realmNodes []string
	dashboardHTTP, err := runtimeDashboardHTTPConfigs(options)
	if err != nil {
		return nil, nil, err
	}
	providerDependencies := func(value any) ([]string, bool) {
		if options, ok := value.(*option.TailscaleCertificateProviderOptions); ok {
			return []string{"endpoint:" + options.Endpoint, "dns-router"}, true
		}
		client, hasHTTP := runtimeCertificateProviderHTTPClient(value)
		if !hasHTTP {
			return nil, false
		}
		resolved := common.PtrValueOrDefault(client)
		if resolved.Tag == "" || resolved.ResolveOnDetour {
			providerHTTP = append(providerHTTP, resolved)
		}
		return []string{"http-manager"}, true
	}
	for i := range options.CertificateProviders {
		provider := options.CertificateProviders[i]
		if provider.Tag == "" {
			provider.Tag = fmt.Sprint(i)
		}
		name := "certificate-provider:" + provider.Tag
		deps, defaults := providerDependencies(provider.Options)
		node, nodeErr := makeNode(name, &provider, deps, defaults)
		if nodeErr != nil {
			return nil, nil, nodeErr
		}
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime certificate provider")
		}
		configs[name] = runtimeNodeOptions{node: node, provider: &provider}
	}
	dnsRuleSets := route.RuntimeDNSRuleSetTags(dnsOptions.Rules)
	for i := range routeOptions.RuleSet {
		set := routeOptions.RuleSet[i]
		if set.Type != "" && set.Type != C.RuleSetTypeInline {
			return nil, nil, fmt.Errorf("runtime source was not frozen")
		}
		if len(set.Tag) != 1 {
			return nil, nil, fmt.Errorf("runtime inline source requires one resolved tag")
		}
		name := "rule-set:" + set.Tag[0]
		node, err := makeNode(name, set, nil, false)
		if err != nil {
			return nil, nil, err
		}
		// Frozen SRS predicates live in private matcher fields, not JSON. Bind
		// their contents to this resource before looking up reusable owners.
		node.Fingerprint = runtimeDigest([]byte(node.Fingerprint + ":" + runtimeRuleSetPrivateFingerprint(set.InlineOptions.Rules)))
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime source")
		}
		sets = append(sets, name)
		metadata := R.RuntimeRuleSetMetadata(set.InlineOptions.Rules)
		// Only SSID/BSSID matchers capture the generation's Wi-Fi reader.
		if metadata.ContainsWIFIRule {
			node.Dependencies = append(node.Dependencies, "platform-runtime")
		}
		configs[name] = runtimeNodeOptions{node: node, ruleSet: &set}
		// platform-runtime tracks process and Wi-Fi requirements across all
		// sets. A route-only set must not invalidate DNS and its endpoints.
		if dnsRuleSets[set.Tag[0]] {
			dnsSets = append(dnsSets, name)
			if metadata.ContainsProcessOwnerRule || metadata.ContainsProcessPathRule ||
				metadata.ContainsWIFIRule || metadata.ContainsIPCIDRRule || metadata.ContainsDNSQueryTypeRule {
				dnsDeps = append(dnsDeps, name)
			}
		}
	}
	for i := range dnsOptions.Servers {
		server := dnsOptions.Servers[i]
		if server.Tag == "" {
			server.Tag = fmt.Sprint(i)
		}
		name := "dns-transport:" + server.Tag
		deps, err := endpointDNS.DNSDependencies(server, name)
		if err != nil {
			return nil, nil, err
		}
		node, err := makeNode(name, &server, deps, true)
		if err != nil {
			return nil, nil, err
		}
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime DNS server")
		}
		configs[name] = runtimeNodeOptions{node: node, transport: &server}
		transports = append(transports, name)
	}
	for i := range options.Inbounds {
		input := options.Inbounds[i]
		if input.Tag == "" {
			input.Tag = fmt.Sprint(i)
		}
		name := "inbound:" + input.Tag
		var deps []string
		if wrapper, ok := input.Options.(option.ListenOptionsWrapper); ok {
			if detour := wrapper.TakeListenOptions().Detour; detour != "" {
				deps = append(deps, "inbound:"+detour)
			}
		}
		capturesDefaults := false
		var tunPhysical []byte
		if tunOptions, ok := input.Options.(*option.TunInboundOptions); ok {
			physical, physicalErr := runtimeTunPhysicalInputs(ctx, options, input.Tag, tunOptions)
			if physicalErr != nil {
				return nil, nil, physicalErr
			}
			tunPhysical, physicalErr = json.Marshal(physical)
			if physicalErr != nil {
				return nil, nil, physicalErr
			}
			for index, output := range options.Outbounds {
				if output.Type == C.TypeBridge {
					tag := output.Tag
					if tag == "" {
						tag = fmt.Sprint(index)
					}
					deps = append(deps, "outbound:"+tag)
				}
			}
			for _, tag := range tunOptions.RouteAddressSet {
				deps = append(deps, "rule-set:"+tag)
			}
			for _, tag := range tunOptions.RouteExcludeAddressSet {
				deps = append(deps, "rule-set:"+tag)
			}
		}
		if wrapper, ok := input.Options.(option.InboundTLSOptionsWrapper); ok {
			tlsOptions := wrapper.TakeInboundTLSOptions()
			if tlsOptions != nil && tlsOptions.Enabled && tlsOptions.CertificateProvider != nil {
				provider := tlsOptions.CertificateProvider
				if provider.Tag != "" {
					deps = append(deps, "certificate-provider:"+provider.Tag)
				} else {
					providerDeps, defaults := providerDependencies(provider.Options)
					deps = append(deps, providerDeps...)
					capturesDefaults = capturesDefaults || defaults
				}
			}
			if tlsOptions != nil && tlsOptions.Enabled && tlsOptions.Reality != nil && tlsOptions.Reality.Enabled {
				handshake := tlsOptions.Reality.Handshake
				capturesDefaults = true
				if handshake.Detour != "" {
					deps = append(deps, "outbound:"+handshake.Detour)
				}
				resolver := handshake.DomainResolver
				if handshake.ServerIsDomain() && (handshake.Detour == "" || resolver != nil) {
					deps = append(deps, "dns-router")
					if resolver != nil && resolver.Server != "" {
						deps = append(deps, "dns-transport:"+resolver.Server)
					}
				}
			}
		}
		if hysteria, ok := input.Options.(*option.Hysteria2InboundOptions); ok && hysteria.Realm != nil {
			// As for a Realm outbound, control HTTP belongs to the captured
			// manager, and STUN hostnames or mapping use the captured router.
			realm := hysteria.Realm
			deps = append(deps, "http-manager")
			if client := common.PtrValueOrDefault(realm.HTTPClient); client.Tag == "" || client.ResolveOnDetour {
				realmHTTP = append(realmHTTP, client)
			}
			if realm.STUNServersIsDomain() || (realm.PortMapping != nil && realm.PortMapping.Enabled) {
				deps = append(deps, "dns-router")
			}
			// STUN hostnames make the constructor capture one transport object.
			if realm.STUNServersIsDomain() {
				capturesDefaults = true
				resolver := realm.STUNDomainResolver
				if resolver == nil || (resolver.Server == "" && resolver.Mode != option.DomainResolverModeRules) {
					resolver = routeOptions.DefaultDomainResolver
				}
				if resolver != nil && resolver.Server != "" {
					deps = append(deps, "dns-transport:"+resolver.Server)
				}
			}
		}
		// The physical ingress routes through the stable admission gateway.
		// It does not capture the current route router merely by listening.
		node, err := makeNode(name, &input, deps, capturesDefaults)
		if err != nil {
			return nil, nil, err
		}
		if tunPhysical != nil {
			node.Fingerprint = runtimeDigest(append(append([]byte(node.Fingerprint), '\n'), tunPhysical...))
		}
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime inbound")
		}
		configs[name] = runtimeNodeOptions{node: node, inbound: &input, index: i}
		inbounds = append(inbounds, name)
	}
	declared := make(map[string]bool)
	for _, rule := range dnsOptions.Rules {
		if (rule.Type == "" || rule.Type == C.RuleTypeDefault) && rule.DefaultOptions.ResolverPolicy != nil {
			declared[*rule.DefaultOptions.ResolverPolicy] = true
		}
	}
	// As in dialer.NewDNSQueryOptions, a dialer captures one transport
	// object (explicit server, default server or the single implicit
	// transport) and keeps an edge to it, or names a resolver policy
	// that is checked here, so a removed policy still fails closed.
	captureResolver := func(name string, options any, deps []string) ([]string, error) {
		var resolver *option.DomainResolveOptions
		if wrapper, ok := options.(option.DialerOptionsWrapper); ok {
			resolver = wrapper.TakeDialerOptions().DomainResolver
		}
		if resolver == nil || (resolver.Server == "" && resolver.Mode != option.DomainResolverModeRules) {
			resolver = routeOptions.DefaultDomainResolver
		}
		switch {
		case resolver != nil && resolver.Mode == option.DomainResolverModeRules:
			if policy := common.PtrValueOrDefault(resolver.Policy); policy != "" && !declared[policy] {
				return nil, fmt.Errorf("unknown DNS resolver policy: %s: %s", policy, name)
			}
		case resolver != nil && resolver.Server != "":
			deps = append(deps, "dns-transport:"+resolver.Server)
		case len(transports) == 1:
			deps = append(deps, transports[0])
		}
		return deps, nil
	}
	for i := range options.Endpoints {
		endpoint := options.Endpoints[i]
		if endpoint.Tag == "" {
			endpoint.Tag = fmt.Sprint(i)
		}
		if value, ok := endpoint.Options.(*option.WireGuardEndpointOptions); ok && !value.System && value.Name != "" {
			// Only a system device has a name. Renaming keeps a userspace one.
			unnamed := *value
			unnamed.Name = ""
			endpoint.Options = &unnamed
		}
		name := "endpoint:" + endpoint.Tag
		deps := endpointDNS.EndpointDependencies(endpoint)
		// WireGuard resolves no peer that is an address.
		wireGuard, ok := endpoint.Options.(*option.WireGuardEndpointOptions)
		if !ok || slices.ContainsFunc(wireGuard.Peers, func(it option.WireGuardPeer) bool { return !M.ParseAddr(it.Address).IsValid() }) {
			var err error
			if deps, err = captureResolver(name, endpoint.Options, deps); err != nil {
				return nil, nil, err
			}
		}
		node, err := makeNode(name, &endpoint, deps, true)
		if err != nil {
			return nil, nil, err
		}
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime endpoint")
		}
		configs[name] = runtimeNodeOptions{node: node, endpoint: &endpoint, index: i}
		outbounds = append(outbounds, name)
	}
	for i := range options.Outbounds {
		outbound := options.Outbounds[i]
		if outbound.Tag == "" {
			outbound.Tag = fmt.Sprint(i)
		}
		name := "outbound:" + outbound.Tag
		var deps []string
		switch value := outbound.Options.(type) {
		case *option.SelectorOutboundOptions:
			for _, tag := range value.Outbounds {
				deps = append(deps, "outbound:"+tag)
			}
		case *option.URLTestOutboundOptions:
			for _, tag := range value.Outbounds {
				deps = append(deps, "outbound:"+tag)
			}
		default:
			captures := false
			var err error
			if wrapper, ok := outbound.Options.(option.DialerOptionsWrapper); ok {
				dialOptions := wrapper.TakeDialerOptions()
				if dialOptions.Detour != "" {
					deps = append(deps, "outbound:"+dialOptions.Detour)
				}
				if server, hasServer := outbound.Options.(option.ServerOptionsWrapper); hasServer && server.TakeServerOptions().ServerIsDomain() {
					resolver := dialOptions.DomainResolver
					hasResolver := resolver != nil && (resolver.Server != "" || resolver.Mode == option.DomainResolverModeRules)
					if dialOptions.Detour == "" || hasResolver {
						deps = append(deps, "dns-router")
						captures = true
						if resolver != nil && resolver.Server != "" {
							deps = append(deps, "dns-transport:"+resolver.Server)
						}
					}
				}
			}
			// These dialers capture a resolver even without a domain server.
			// Tailcat uses it for DERP bootstrap, including on a detour.
			if outbound.Type == C.TypeDirect || outbound.Type == C.TypeNaive || outbound.Type == C.TypeTailcat {
				deps = append(deps, "dns-router")
				captures = true
			}
			// SOCKS4 looks up destinations by DNS rules and captures no transport.
			if socks, ok := outbound.Options.(*option.SOCKSOutboundOptions); ok && socks.Version == "4" {
				deps = append(deps, "dns-router")
			}
			// ECH without a static config builds DNS query options from the
			// constructor's transports on each config fetch, whatever the server.
			if wrapper, ok := outbound.Options.(option.OutboundTLSOptionsWrapper); ok {
				if tlsOptions := wrapper.TakeOutboundTLSOptions(); tlsOptions != nil && tlsOptions.Enabled && tls.QueriesECHConfig(*tlsOptions) {
					deps = append(deps, "dns-router")
					captures = true
					// Realm skips the captured-transport edge below, and a late-bound
					// explicit resolver is not reached through the router.
					if dialer, ok := outbound.Options.(option.DialerOptionsWrapper); ok {
						if resolver := dialer.TakeDialerOptions().DomainResolver; resolver != nil && resolver.Server != "" {
							deps = append(deps, "dns-transport:"+resolver.Server)
						}
					}
				}
			}
			if hysteria, ok := outbound.Options.(*option.Hysteria2OutboundOptions); ok && hysteria != nil && hysteria.Realm != nil {
				// Control HTTP always belongs to the captured manager. Literal-only
				// STUN without mapping never consults Realm's resolver; keeping that
				// unused router would manufacture a bootstrap cycle. Mapping still
				// needs DNS for hostnames learned later from device discovery.
				deps = append(deps, "http-manager")
				if hysteria.Realm.STUNServersIsDomain() || (hysteria.Realm.PortMapping != nil && hysteria.Realm.PortMapping.Enabled) {
					deps = append(deps, "dns-router")
					// Realm resolves STUN and discovered mapping-device hostnames on
					// its captured resolver. Empty Server/literal STUN cannot hide it.
					resolver := hysteria.DomainResolver
					if resolver == nil || (resolver.Server == "" && resolver.Mode != option.DomainResolverModeRules) {
						resolver = routeOptions.DefaultDomainResolver
					}
					if resolver != nil && resolver.Server != "" {
						deps = append(deps, "dns-transport:"+resolver.Server)
					} else if (resolver == nil || resolver.Mode != option.DomainResolverModeRules) && len(dnsOptions.Servers) > 1 {
						return nil, nil, fmt.Errorf("runtime Realm STUN/device lookup requires an explicit or default domain resolver: %s", name)
					}
				}
				client := common.PtrValueOrDefault(hysteria.Realm.HTTPClient)
				for _, tag := range []string{client.Tag, routeOptions.DefaultHTTPClient} {
					if tag == "" {
						continue
					}
					matches := 0
					for _, definition := range options.HTTPClients {
						if definition.Tag == tag {
							matches++
						}
					}
					if matches != 1 {
						return nil, nil, fmt.Errorf("runtime Realm HTTP client requires one definition: %s", tag)
					}
				}
				if client.Tag == "" || client.ResolveOnDetour {
					// ResolveTransport creates an inline owner in this manager.
					// A plain named reference borrows its existing named definition.
					realmHTTP = append(realmHTTP, client)
				}
				realmNodes = append(realmNodes, name)
			}
			// The Realm walk below must see this edge.
			if captures && !slices.Contains(realmNodes, name) {
				if deps, err = captureResolver(name, outbound.Options, deps); err != nil {
					return nil, nil, err
				}
			}
		}
		_, capturesDialerDefaults := outbound.Options.(option.DialerOptionsWrapper)
		node, err := makeNode(name, &outbound, deps, capturesDialerDefaults)
		if err != nil {
			return nil, nil, err
		}
		if selector, ok := outbound.Options.(*option.SelectorOutboundOptions); ok && selector.EphemeralPoolProbe {
			node.Fingerprint = runtimeDigest([]byte(node.Fingerprint + ":ephemeral-pool-probe"))
		}
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime outbound")
		}
		configs[name] = runtimeNodeOptions{node: node, outbound: &outbound, index: i}
		outbounds = append(outbounds, name)
	}
	for i := range options.Services {
		item := options.Services[i]
		if adapter.RuntimeStableAPIService(item) {
			continue // Owned once by stable API ingress.
		}
		if item.Tag == "" {
			item.Tag = fmt.Sprint(i)
		}
		name := "service:" + item.Tag
		deps, clients, privateInbounds := runtimeServiceDependencies(item.Options)
		providerHTTP = append(providerHTTP, clients...)
		if wrapper, ok := item.Options.(option.InboundTLSOptionsWrapper); ok {
			tlsOptions := wrapper.TakeInboundTLSOptions()
			if tlsOptions != nil && tlsOptions.Enabled && tlsOptions.CertificateProvider != nil {
				provider := tlsOptions.CertificateProvider
				if provider.Tag != "" {
					deps = append(deps, "certificate-provider:"+provider.Tag)
				} else {
					extra, _ := providerDependencies(provider.Options)
					deps = append(deps, extra...)
				}
			}
		}
		node, err := makeNode(name, &item, deps, true)
		if err != nil {
			return nil, nil, err
		}
		if _, exists := configs[name]; exists {
			return nil, nil, fmt.Errorf("duplicate runtime service")
		}
		configs[name] = runtimeNodeOptions{node: node, service: &item}
		for _, inboundName := range privateInbounds {
			config, exists := configs[inboundName]
			if !exists {
				return nil, nil, fmt.Errorf("service managed inbound absent: %s", inboundName)
			}
			config.node.Dependencies = append(config.node.Dependencies, name)
			configs[inboundName] = config
		}
	}
	// Memory-pressure readers capture an exact OOM service pointer during native
	// setup. Multiple OOM definitions are rejected rather than map-order selected.
	oomName := ""
	for name, config := range configs {
		if config.service != nil {
			if _, ok := config.service.Options.(*option.OOMKillerServiceOptions); ok {
				if oomName != "" {
					return nil, nil, fmt.Errorf("multiple OOM services are ambiguous")
				}
				oomName = name
			}
		}
	}
	if oomName != "" {
		for name, config := range configs {
			kind := ""
			if config.inbound != nil {
				kind = config.inbound.Type
			}
			if config.outbound != nil {
				kind = config.outbound.Type
			}
			if config.endpoint != nil {
				kind = config.endpoint.Type
			}
			switch kind {
			case "wireguard", "tailscale", "tailcat", "openvpn", "openconnect", "masque":
				config.node.Dependencies = append(config.node.Dependencies, oomName)
				configs[name] = config
			}
		}
	}
	// Named HTTP definitions and the implicit default capture their actual
	// detour/resolver closure. The manager is a graph-owned component even when
	// there are no named definitions: its implicit default captures Final.
	var httpDeps []string
	var implicitHTTPDefault string
	// Whether every HTTP use of the router names its transport, which has
	// its own edge. The Realm walk then need not expand the router.
	httpRouterScoped := true
	if len(options.HTTPClients) == 0 && routeOptions.DefaultHTTPClient == "" {
		if routeOptions.Final != "" {
			implicitHTTPDefault = "outbound:" + routeOptions.Final
			httpDeps = append(httpDeps, implicitHTTPDefault)
		}
	}
	var allHTTP []option.HTTPClientOptions
	for _, client := range options.HTTPClients {
		allHTTP = append(allHTTP, client.Options())
	}
	allHTTP = append(allHTTP, providerHTTP...)
	allHTTP = append(allHTTP, realmHTTP...)
	for _, client := range dashboardHTTP {
		allHTTP = append(allHTTP, client.Options)
	}
	for _, value := range allHTTP {
		if value.Tag != "" && value.ResolveOnDetour {
			for _, definition := range options.HTTPClients {
				if definition.Tag == value.Tag {
					value = definition.Options()
					value.ResolveOnDetour = true
					break
				}
			}
		}
		if value.DefaultOutbound && value.Detour == "" && routeOptions.Final != "" {
			httpDeps = append(httpDeps, "outbound:"+routeOptions.Final)
		}
		if value.Detour != "" {
			httpDeps = append(httpDeps, "outbound:"+value.Detour)
		}
		resolver := value.DomainResolver
		hasResolver := resolver != nil && (resolver.Server != "" || resolver.Mode == option.DomainResolverModeRules)
		dials := value.Detour == "" || value.ResolveOnDetour || hasResolver
		// ECH config fetches query DNS even when the detour resolves the server.
		if dials || tls.QueriesECHConfig(common.PtrValueOrDefault(value.TLS)) {
			httpDeps = append(httpDeps, "dns-router")
			if !hasResolver {
				resolver = routeOptions.DefaultDomainResolver
			}
			if resolver != nil && resolver.Server != "" {
				httpDeps = append(httpDeps, "dns-transport:"+resolver.Server)
			}
			if dials || resolver == nil || resolver.Server == "" || resolver.Mode == option.DomainResolverModeRules {
				httpRouterScoped = false
			}
		}
	}
	httpConfig := struct {
		Clients        []option.HTTPClient
		ProviderInline []option.HTTPClientOptions
		RealmInline    []option.HTTPClientOptions
		Dashboard      []runtimeDashboardHTTPConfig
		Default        string
	}{options.HTTPClients, providerHTTP, realmHTTP, dashboardHTTP, routeOptions.DefaultHTTPClient}
	httpNode, err := makeNode("http-manager", httpConfig, httpDeps, true)
	if err != nil {
		return nil, nil, err
	}
	// These are constructor-only controls intentionally omitted from option JSON.
	// They must still invalidate a programmatically constructed receiving owner.
	for _, client := range allHTTP {
		httpNode.Fingerprint = runtimeDigest([]byte(fmt.Sprintf("%s:%t:%t:%t:%t", httpNode.Fingerprint, client.DefaultOutbound, client.ResolveOnDetour, client.DirectResolver, client.DisableEmptyDirectCheck)))
	}
	configs["http-manager"] = runtimeNodeOptions{node: httpNode}
	// The DNS router finds rule and default servers by tag in each query's
	// admitted view. A stateless wire transport whose detour reaches a group is
	// late-bound there; object-captured defaults and all others keep the edge.
	lateBound := make(map[string]bool)
	defaultResolver := common.PtrValueOrDefault(routeOptions.DefaultDomainResolver).Server
	var soleResolver string
	if len(transports) > 1 {
		for _, name := range transports {
			server := configs[name].transport
			switch server.Type {
			case C.DNSTypeUDP, C.DNSTypeTCP, C.DNSTypeTLS, C.DNSTypeHTTPS, C.DNSTypeQUIC, C.DNSTypeHTTP3:
			default:
				continue
			}
			wrapper, ok := server.Options.(option.DialerOptionsWrapper)
			if !ok || wrapper.TakeDialerOptions().Detour == "" || server.Tag == defaultResolver {
				continue
			}
			seen := make(map[string]bool)
			pending := slices.Clone(configs[name].node.Dependencies)
			for len(pending) > 0 && !lateBound[name] {
				dependency := pending[len(pending)-1]
				pending = pending[:len(pending)-1]
				if dependency == "dns-router" || seen[dependency] {
					continue
				}
				seen[dependency] = true
				config := configs[dependency]
				lateBound[name] = config.outbound != nil && (config.outbound.Type == C.TypeSelector || config.outbound.Type == C.TypeURLTest)
				pending = append(pending, config.node.Dependencies...)
			}
		}
	} else if len(transports) == 1 && configs[transports[0]].transport.Tag != defaultResolver {
		soleResolver = transports[0]
	}
	var lateDeps []string
	for _, name := range transports {
		if lateBound[name] {
			lateDeps = append(lateDeps, name)
		} else {
			dnsDeps = append(dnsDeps, name)
		}
	}
	if dnsOptions.Final != "" && !lateBound["dns-transport:"+dnsOptions.Final] {
		dnsDeps = append(dnsDeps, "dns-transport:"+dnsOptions.Final)
	}
	// Compare the client's effective cache policy without rewriting saved options.
	// The timeout belongs to the admitted query, not the lifetime of the resolver.
	dnsOptions.Timeout = 0
	dnsOptions.IndependentCache = false
	dnsOptions.CacheCapacity = max(dnsOptions.CacheCapacity, dns.MinCacheCapacity)
	dnsNode, err := makeNode("dns-router", dnsOptions, dnsDeps, false)
	if err != nil {
		return nil, nil, err
	}
	// Late-bound predicates still require their referenced tag to exist.
	slices.Sort(dnsSets)
	dnsNode.Fingerprint = runtimeDigest([]byte(dnsNode.Fingerprint + ":" + strings.Join(dnsSets, "\x00")))
	cache := service.FromContext[adapter.CacheFile](ctx)
	configs["dns-router"] = runtimeNodeOptions{node: dnsNode, dnsCache: cache != nil && (cache.StoreDNS() || cache.StoreRDRC())}
	// FakeIP and resolve actions look up transports in the captured manager.
	routeDeps := append(append(append(append([]string{"dns-router", "http-manager"}, sets...), outbounds...), inbounds...), lateDeps...)
	if routeOptions.Final != "" {
		routeDeps = append(routeDeps, "outbound:"+routeOptions.Final)
	}
	routeNode, err := makeNode("route-router", routeOptions, routeDeps, false)
	if err != nil {
		return nil, nil, err
	}
	configs["route-router"] = runtimeNodeOptions{node: routeNode}
	if options.NTP != nil && options.NTP.Enabled {
		ntpOptions := *options.NTP
		var deps []string
		if ntpOptions.Detour != "" {
			deps = append(deps, "outbound:"+ntpOptions.Detour)
		}
		resolver := ntpOptions.DomainResolver
		serverDomain := ntpOptions.Server == "" || ntpOptions.ServerIsDomain()
		if serverDomain && (ntpOptions.Detour == "" || resolver != nil) {
			deps = append(deps, "dns-router")
			if resolver != nil && resolver.Server != "" {
				deps = append(deps, "dns-transport:"+resolver.Server)
			}
		}
		node, err := makeNode("ntp", ntpOptions, deps, true)
		if err != nil {
			return nil, nil, err
		}
		configs["ntp"] = runtimeNodeOptions{node: node}
		// Constructor-captured TLS clocks cannot silently switch to a replacement.
		// Shared clock/DNS cycles become one existing ownership cohort.
		for name, config := range configs {
			consumes := name == "http-manager" || config.service != nil || config.provider != nil || config.endpoint != nil || config.outbound != nil || config.transport != nil
			if config.inbound != nil && config.inbound.Type != C.TypeTun {
				consumes = true
			}
			if consumes {
				config.node.Dependencies = append(config.node.Dependencies, "ntp")
				configs[name] = config
			}
		}
	}
	platformNode, platformErr := makeNode("platform-runtime", route.RuntimeRequirementsFor(ctx, routeOptions, dnsOptions), nil, false)
	if platformErr != nil {
		return nil, nil, platformErr
	}
	configs["platform-runtime"] = runtimeNodeOptions{node: platformNode}
	for name, config := range configs {
		capture := name == "route-router" || name == "dns-router"
		if config.transport != nil && config.transport.Type == C.DNSTypeLocal {
			capture = true
		}
		if capture {
			config.node.Dependencies = append(config.node.Dependencies, "platform-runtime")
			configs[name] = config
		}
	}
	runtimeBindHTTPSSelectorDetours(configs, lateBound, soleResolver)
	nodes := make([]runtimegraph.DependencyNode, 0, len(configs))
	for _, config := range configs {
		nodes = append(nodes, config.node)
	}
	// The nodes and constructor inputs share their dependency slices.
	if err := runtimeconfig.ResolveEndpointReferences(nodes); err != nil {
		return nil, nil, err
	}
	platformBootstrap := false
	if len(realmNodes) > 0 && implicitHTTPDefault != "" {
		platform := service.FromContext[adapter.PlatformInterface](ctx)
		platformBootstrap = platform != nil && (C.IsAndroid || (routeOptions.AutoDetectInterface &&
			(platform.UsePlatformNetworkInterfaces() || platform.UsePlatformAutoDetectInterfaceControl())))
	}
	for _, name := range realmNodes {
		// Ordinary ownership SCCs (e.g. DNS/direct) remain valid. A Realm
		// consumer cannot bootstrap through its own HTTP/STUN/detour closure,
		// directly or through another consumer/default/endpoint.
		ignoreDefault := implicitHTTPDefault != "" && !platformBootstrap && runtimeRealmDirectBootstrap(ctx, defaults, configs,
			configs[name].outbound.Options.(*option.Hysteria2OutboundOptions))
		seen := make(map[string]bool)
		var visit func(string) error
		visit = func(dependency string) error {
			if dependency == name {
				return fmt.Errorf("runtime Realm dependency cycle: %s", name)
			}
			if seen[dependency] {
				return nil
			}
			config, exists := configs[dependency]
			if !exists {
				return fmt.Errorf("missing runtime Realm dependency: %s", dependency)
			}
			seen[dependency] = true
			// The manager creates a general fallback that Realm's ResolveTransport
			// does not use. Ignore that single ownership edge only in this walk.
			skipDefault := ignoreDefault && dependency == "http-manager"
			for _, next := range config.node.Dependencies {
				if skipDefault && next == implicitHTTPDefault {
					skipDefault = false // An explicit capture of the same edge still counts.
					continue
				}
				// ECH queries that name a transport bypass DNS rules (dns.Router.Exchange).
				if dependency == "http-manager" && next == "dns-router" && httpRouterScoped {
					continue
				}
				if err := visit(next); err != nil {
					return err
				}
			}
			return nil
		}
		for _, dependency := range configs[name].node.Dependencies {
			if err := visit(dependency); err != nil {
				return nil, nil, err
			}
		}
	}
	// Outbounds and endpoints capture route.RuntimeDialDNSRouter instead of this
	// router, so DNS rule and platform changes do not rebuild them. Their captured
	// transport edges were added with their other dependencies. Realm keeps its
	// exact router edge, which its bootstrap walk above follows.
	for i := range nodes {
		config := configs[nodes[i].Name]
		if config.outbound == nil && config.endpoint == nil || slices.Contains(realmNodes, nodes[i].Name) || !slices.Contains(nodes[i].Dependencies, "dns-router") {
			continue
		}
		dependencies := slices.DeleteFunc(slices.Clone(nodes[i].Dependencies), func(name string) bool { return name == "dns-router" })
		slices.Sort(dependencies)
		nodes[i].Dependencies = slices.Compact(dependencies)
		config.node = nodes[i]
		configs[nodes[i].Name] = config
	}
	if naive.RuntimeClientSharing {
		nodes, err = runtimeShareNaiveClients(ctx, nodes, configs, defaultsBytes)
		if err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	if configs["dns-router"].dnsCache {
		runtimeBindDNSCacheDependencies(nodes, configs, lateDeps, soleResolver)
	}
	return nodes, configs, nil
}

// The DNS client's persistent data depends on the transports in its admitted
// view, even when it does not own them. Keep those edges out of the startup
// graph, but bind the DNS router and its on-disk namespace to their content.
func runtimeBindDNSCacheDependencies(nodes []runtimegraph.DependencyNode, configs map[string]runtimeNodeOptions, lateDeps []string, soleResolver string) {
	pending := slices.Clone(lateDeps)
	if configs[soleResolver].selectorDNS {
		pending = append(pending, soleResolver)
	}
	if len(pending) == 0 {
		return
	}
	seen := map[string]bool{"dns-router": true}
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[name] {
			continue
		}
		seen[name] = true
		config := configs[name]
		pending = append(pending, config.node.Dependencies...)
		if config.selectorDNS {
			// HTTPS can resolve its selector in the admitted view itself.
			https := config.transport.Options.(*option.RemoteHTTPSDNSServerOptions)
			pending = append(pending, "outbound:"+https.Detour)
		}
	}
	delete(seen, "dns-router")
	hash := sha256.New()
	for _, node := range nodes {
		if seen[node.Name] {
			runtimegraph.HashField(hash, node.Name)
			runtimegraph.HashField(hash, node.Fingerprint)
			runtimegraph.HashField(hash, fmt.Sprint(len(node.Dependencies)))
			for _, dependency := range slices.Sorted(slices.Values(node.Dependencies)) {
				runtimegraph.HashField(hash, dependency)
			}
		}
	}
	for i, node := range nodes {
		if node.Name == "dns-router" {
			runtimegraph.HashField(hash, node.Fingerprint)
			nodes[i].Fingerprint = hex.EncodeToString(hash.Sum(nil))
			config := configs[node.Name]
			config.node = nodes[i]
			configs[node.Name] = config
			break
		}
	}
}

// Only router-owned HTTPS transports have a full admitted view at request
// time. Other DNS consumers still need a captured detour from construction.
func runtimeBindHTTPSSelectorDetours(configs map[string]runtimeNodeOptions, lateBound map[string]bool, soleResolver string) {
	captured := make(map[string]bool)
	for name, config := range configs {
		if name == "route-router" || name == "dns-router" {
			continue
		}
		for _, dependency := range config.node.Dependencies {
			if lateBound[dependency] || dependency == soleResolver {
				captured[dependency] = true
			}
			if soleResolver != "" && dependency == "dns-router" {
				// A constructor using the router's manager can implicitly pin
				// its sole transport, even without an explicit resolver tag.
				captured[soleResolver] = true
			}
		}
	}
	for name, config := range configs {
		if (!lateBound[name] && name != soleResolver) || captured[name] || config.transport.Type != C.DNSTypeHTTPS {
			continue
		}
		https := config.transport.Options.(*option.RemoteHTTPSDNSServerOptions)
		if !tls.ClientBootstrapStatic(https.TLS) {
			continue
		}
		detour := "outbound:" + https.Detour
		group := configs[detour].outbound
		if group == nil || group.Type != C.TypeSelector {
			continue
		}
		config.selectorDNS = true
		config.node.Fingerprint = runtimeDigest([]byte(config.node.Fingerprint + ":selector-https"))
		config.node.Dependencies = slices.DeleteFunc(slices.Clone(config.node.Dependencies), func(dependency string) bool {
			return dependency == detour
		})
		configs[name] = config
	}
}

func runtimeRealmDirectBootstrap(ctx context.Context, defaults adapter.NetworkOptions, configs map[string]runtimeNodeOptions, outbound *option.Hysteria2OutboundOptions) bool {
	realm := outbound.Realm
	if (realm.PortMapping != nil && realm.PortMapping.Enabled) ||
		!tls.ClientBootstrapStatic(outbound.TLS) {
		return false
	}
	control := common.PtrValueOrDefault(realm.HTTPClient)
	// A named reference makes the graph ineligible for the implicit-default
	// shortcut. All named ownership and existing cycle checks remain intact.
	if control.Tag != "" || (control.Engine != "" && control.Engine != C.TLSEngineGo) ||
		control.Version < 0 || control.Version > 2 ||
		!tls.ClientBootstrapStatic(control.TLS) {
		return false
	}
	nextResolver := func(options dialer.Options) (string, bool) {
		if options.DefaultOutbound {
			return "", false
		}
		physical := options
		if tag := options.Options.Detour; tag != "" {
			next := configs["outbound:"+tag].outbound
			if next == nil || next.Type != C.TypeDirect {
				return "", false
			}
			directOptions, ok := next.Options.(*option.DirectOutboundOptions)
			if !ok || directOptions == nil || directOptions.Detour != "" {
				return "", false
			}
			physical = dialer.DirectOutboundOptions(ctx, directOptions.DialerOptions)
			if options.RemoteIsDomain && !options.ResolvesAddress() {
				options = physical
			}
		}
		if physical.Options.ProtectPath != "" || physical.Options.NetNs != "" {
			return "", false
		}
		if !options.RemoteIsDomain {
			return "", true
		}
		tag := options.FixedResolver(defaults)
		return tag, tag != ""
	}
	prove := func(options dialer.Options) bool {
		seen := make(map[string]bool)
		for {
			tag, known := nextResolver(options)
			if !known || tag == "" {
				return known
			}
			transport := configs["dns-transport:"+tag].transport
			if transport == nil || seen[tag] {
				return false
			}
			seen[tag] = true
			switch value := transport.Options.(type) {
			case *option.RemoteDNSServerOptions:
				if transport.Type != C.DNSTypeUDP {
					return false
				}
				options = dns.RemoteDialerOptions(ctx, *value)
			case *option.RemoteHTTPSDNSServerOptions:
				if transport.Type != C.DNSTypeHTTPS || !tls.ClientBootstrapStatic(value.TLS) {
					return false
				}
				options = dns.RemoteDialerOptions(ctx, value.RemoteDNSServerOptions)
			default:
				return false
			}
		}
	}
	// The actual HTTP dialer can receive any redirect hostname even when the
	// original URL is an IP literal. Prove its resolver in both cases.
	return prove(httpclient.TransportDialerOptions(ctx, control)) && prove(dialer.Hysteria2OutboundOptions(ctx, *outbound))
}

func runtimeShareNaiveClients(ctx context.Context, nodes []runtimegraph.DependencyNode, configs map[string]runtimeNodeOptions, defaults []byte) ([]runtimegraph.DependencyNode, error) {
	groups := make(map[string][]int)
	for i, node := range nodes {
		config := configs[node.Name].outbound
		if config == nil || config.Type != C.TypeNaive {
			continue
		}
		options, ok := config.Options.(*option.NaiveOutboundOptions)
		if !ok || !runtimeNaiveClientShareable(options) {
			continue
		}
		// Members register their server identity with the client. Everything
		// else, including the outgoing edges, selects the client.
		projection, tls := *options, *options.TLS
		projection.ServerOptions, projection.Username, projection.Password = option.ServerOptions{}, "", ""
		projection.ExtraHeaders, projection.UDPOverTCP, projection.TLS = nil, nil, &tls
		tls.ServerName = ""
		if tls.ECH != nil {
			tls.ECH = &option.OutboundECHOptions{Enabled: tls.ECH.Enabled}
		}
		encoded, err := json.MarshalContext(ctx, &projection)
		if err != nil {
			return nil, err
		}
		encoded = append(append(append(encoded, '\n'), strings.Join(node.Dependencies, "\n")...), '\n')
		key := runtimeDigest(append(encoded, defaults...))
		groups[key] = append(groups[key], i)
	}
	var cyclic map[string]bool
	for key, members := range groups {
		if len(members) < 2 {
			continue
		}
		if cyclic == nil {
			cohorts, err := runtimegraph.DependencyCohorts(nodes)
			if err != nil {
				return nil, err
			}
			cyclic = make(map[string]bool)
			for _, cohort := range cohorts {
				if len(cohort.Members) > 1 {
					for _, member := range cohort.Members {
						cyclic[member] = true
					}
				}
			}
		}
		// A cyclic member would pull the client into its cohort.
		members = slices.DeleteFunc(members, func(i int) bool {
			return cyclic[nodes[i].Name] || slices.Contains(nodes[i].Dependencies, nodes[i].Name)
		})
		if len(members) < 2 {
			continue
		}
		// The client depends only on the members' common edges and survives
		// their changes. Each graph's members bind the client it retains.
		name := "naive-client:" + key
		first := nodes[members[0]]
		for _, i := range members {
			node := &nodes[i]
			node.Dependencies = append(slices.Clone(node.Dependencies), name)
			config := configs[node.Name]
			config.node = *node
			config.naiveClient = name
			configs[node.Name] = config
		}
		node := runtimegraph.DependencyNode{Name: name, Fingerprint: key, Dependencies: slices.Clone(first.Dependencies)}
		nodes = append(nodes, node)
		configs[name] = runtimeNodeOptions{node: node, naiveOptions: configs[first.Name].outbound.Options.(*option.NaiveOutboundOptions)}
	}
	return nodes, nil
}

func runtimeNaiveClientShareable(options *option.NaiveOutboundOptions) bool {
	if options == nil || options.Detour != "" || options.InsecureConcurrency > 1 ||
		options.TCPKeepAliveSystemDefaults || options.UDPBindPort != 0 || options.UDPFragmentDefault {
		return false
	}
	tls := options.TLS
	if tls == nil || !tls.Enabled || tls.CertificatePath != "" || tls.ClientCertificatePath != "" ||
		tls.ClientKeyPath != "" || tls.ECH != nil && tls.ECH.ConfigPath != "" {
		return false
	}
	// Header.Build merges case aliases in map iteration order. The first value
	// could differ between two clients constructed with the same options.
	// Control headers could replace the isolation key of a shared stream.
	headers := make(map[string]bool)
	for key, values := range options.ExtraHeaders {
		if len(values) == 0 {
			continue
		}
		key = strings.ToLower(key)
		if headers[key] || key == "" || key[0] == '-' || key[0] == ':' || key == "host" {
			return false
		}
		headers[key] = true
	}
	return true
}

// Hash the persisted matcher data without expanding IP ranges into prefixes or
// dumping domains. Derived indexes and storage addresses are not predicates.
func runtimeRuleSetPrivateFingerprint(rules []option.HeadlessRule) string {
	h := sha256.New()
	runtimegraph.HashField(h, "rule-set-private-conditions-v1")
	var word [8]byte
	number := func(value uint64) {
		binary.BigEndian.PutUint64(word[:], value)
		h.Write(word[:])
	}
	matcher := func(name string, data domain.Mmap) {
		runtimegraph.HashField(h, name)
		for _, values := range [][]uint64{data.Leaves, data.LabelBitmap} {
			number(uint64(len(values)))
			for _, value := range values {
				number(value)
			}
		}
		number(uint64(len(data.Labels)))
		h.Write(data.Labels)
	}
	addresses := func(name string, set *ipset.Set) {
		runtimegraph.HashField(h, name)
		number(uint64(len(set.Ranges4())))
		for _, value := range set.Ranges4() {
			number(uint64(value.From))
			number(uint64(value.To))
		}
		number(uint64(len(set.Ranges6())))
		for _, value := range set.Ranges6() {
			h.Write(value.From[:])
			h.Write(value.To[:])
		}
	}
	var visit func([]option.HeadlessRule)
	visit = func(rules []option.HeadlessRule) {
		number(uint64(len(rules)))
		for _, rule := range rules {
			if rule.Type == C.RuleTypeLogical {
				runtimegraph.HashField(h, C.RuleTypeLogical)
				visit(rule.LogicalOptions.Rules)
				continue
			}
			runtimegraph.HashField(h, C.RuleTypeDefault)
			options := rule.DefaultOptions
			// These precedence rules mirror NewDefaultHeadlessRule: a public
			// predicate takes precedence over its private compiled equivalent.
			if len(options.Domain) == 0 && len(options.DomainSuffix) == 0 && options.DomainMatcher != nil {
				matcher("domain", options.DomainMatcher.Mmap())
			}
			if len(options.SourceIPCIDR) == 0 && options.SourceIPSet != nil {
				addresses("source-ip", options.SourceIPSet)
			}
			if len(options.IPCIDR) == 0 && options.IPSet != nil {
				addresses("destination-ip", options.IPSet)
			}
			if len(options.AdGuardDomain) > 0 {
				// AdGuard source predicates are also excluded from JSON.
				runtimegraph.HashField(h, "adguard-source")
				number(uint64(len(options.AdGuardDomain)))
				for _, value := range options.AdGuardDomain {
					runtimegraph.HashField(h, value)
				}
			} else if options.AdGuardDomainMatcher != nil {
				matcher("adguard", options.AdGuardDomainMatcher.Mmap())
			}
		}
	}
	visit(rules)
	return hex.EncodeToString(h.Sum(nil))
}

// TUN captures stable host services and constructor capabilities, not the
// immutable default-dialer/DNS policy used by ordinary graph consumers. The
// stable owner cannot replace monitor identities within one Box lifetime.
type runtimeTunPhysicalInput struct {
	NetworkMonitor, InterfaceMonitor, AndroidPackageRouting                                 bool
	Platform, PlatformInterface, NetworkExtension, IncludeAllNetworks, PlatformAutoRedirect bool
	OverrideAndroidVPN                                                                      bool
	BridgeInterfaces                                                                        []string
	LinuxGSO                                                                                bool
}

func runtimeTunPhysicalInputs(ctx context.Context, options option.Options, tag string, tunOptions *option.TunInboundOptions) (runtimeTunPhysicalInput, error) {
	var result runtimeTunPhysicalInput
	if options.Route != nil {
		result.OverrideAndroidVPN = options.Route.OverrideAndroidVPN
	}
	if network := service.FromContext[adapter.NetworkManager](ctx); network != nil {
		result.NetworkMonitor = network.NetworkMonitor() != nil
		result.InterfaceMonitor = network.InterfaceMonitor() != nil
		result.BridgeInterfaces = append([]string(nil), network.BridgeInterfaces()...)
		sort.Strings(result.BridgeInterfaces)
	}
	platform := service.FromContext[adapter.PlatformInterface](ctx)
	if platform != nil {
		result.Platform = true
		result.PlatformInterface = platform.UsePlatformInterface()
		result.NetworkExtension = platform.UnderNetworkExtension()
		if result.NetworkExtension {
			result.IncludeAllNetworks = platform.NetworkExtensionIncludeAllNetworks()
		}
		if tunOptions.AutoRedirect {
			result.PlatformAutoRedirect = platform.UsePlatformAutoRedirect()
		}
	}
	result.AndroidPackageRouting = C.IsAndroid && !result.Platform
	for _, outbound := range options.Outbounds {
		if outbound.Type == C.TypeBridge {
			return result, fmt.Errorf("TUN bridge topology cannot be precomputed before bridge physical startup; restart-required")
		}
	}
	if !C.IsLinux {
		return result, nil
	}
	mtu := tunOptions.MTU
	if mtu == 0 {
		if result.NetworkExtension {
			mtu = 4064
		} else if C.IsAndroid {
			mtu = 9000
		} else {
			mtu = 65535
		}
	}
	if !result.PlatformInterface {
		switch tunOptions.Stack {
		case "", "go", "gvisor":
			result.LinuxGSO = mtu < 49152
		}
	}
	if !result.Platform && protocolTun.ReservesLinuxRuntimeFlow(tag, tunOptions) {
		result.LinuxGSO = true
	}
	// The concrete TUN Start scans TCP FlowOutbound only when there is no
	// platform interface object and constructor-derived GSO is still disabled.
	if !result.Platform && !result.LinuxGSO {
		flow, err := runtimeTunTCPFlowCapability(options)
		if err != nil {
			return result, err
		}
		result.LinuxGSO = flow
	}
	return result, nil
}

func runtimeTunTCPFlowCapability(options option.Options) (bool, error) {
	flow := false
	for _, outbound := range options.Outbounds {
		switch outbound.Type {
		case C.TypeBridge:
			flow = true // PreMatchFlow(TCP, invalid address) is Flow.
		case C.TypeDirect, C.TypeBlock, C.TypeDNS, C.TypeSOCKS, C.TypeHTTP, C.TypeShadowsocks, C.TypeSnell, C.TypeVMess, C.TypeTrojan, C.TypeNaive, C.TypeHysteria, C.TypeTor, C.TypeSSH, C.TypeShadowTLS, C.TypeAnyTLS, C.TypeShadowsocksR, C.TypeVLESS, C.TypeTUIC, C.TypeHysteria2, C.TypeSelector, C.TypeURLTest:
			// Direct only requests Flow for ICMP. These other built-ins do not
			// implement FlowOutbound; selector membership does not change that.
		default:
			return false, fmt.Errorf("TUN TCP FlowOutbound capability cannot be precomputed for outbound type %q", outbound.Type)
		}
	}
	for _, endpoint := range options.Endpoints {
		switch endpoint.Type {
		case C.TypeWireGuard, C.TypeTailscale, C.TypeIKEv2Client, C.TypeIKEv2Server, C.TypeOpenConnect, C.TypeOpenVPNClient, C.TypeOpenVPNServer, C.TypeMASQUEClient, C.TypeMASQUEServer:
			flow = true
		default:
			return false, fmt.Errorf("TUN TCP FlowOutbound capability cannot be precomputed for endpoint type %q", endpoint.Type)
		}
	}
	return flow, nil
}

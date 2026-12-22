package boxruntime

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"fmt"
	"sort"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

// This manifest describes the bounded daily-update surface, not the full schema.
// Unsupported custom/structural variants are explicit boundaries, not an implicit
// implementation queue. No fallback invokes destructive reload.
func runtimeConfigCompatibility(ctx context.Context, previous, next []byte, options option.Options) ([]RuntimeImpact, []RuntimePlanError) {
	return runtimeConfigCompatibilityWithClientImpactPolicy(ctx, previous, next, options, RuntimeClientImpactPolicyLegacy, nil)
}

func runtimeConfigCompatibilityWithClientImpactPolicy(ctx context.Context, previous, next []byte, options option.Options, policy RuntimeClientImpactPolicyVersion, factory log.Factory) ([]RuntimeImpact, []RuntimePlanError) {
	var before, after map[string]stdjson.RawMessage
	if err := stdjson.Unmarshal(previous, &before); err != nil {
		return nil, []RuntimePlanError{{Code: "INVALID_ACTIVE_SNAPSHOT"}}
	}
	if err := stdjson.Unmarshal(next, &after); err != nil {
		return nil, []RuntimePlanError{{Code: "INVALID_CANDIDATE_SNAPSHOT"}}
	}
	logToggleEligible := runtimeClientLogToggleEligible(ctx, before["log"], after["log"], policy, factory)
	dashboardChange := runtimeClientDashboardChange(before["services"], after["services"], policy)
	if impacts, problems := runtimeDailyStructuralChangesWithClientImpactPolicy(before, after, policy, logToggleEligible, dashboardChange); len(problems) != 0 {
		return impacts, problems
	}
	var problems []RuntimePlanError
	if options.Log != nil && options.Log.Level != "" {
		if _, err := log.ParseLevel(options.Log.Level); err != nil {
			problems = append(problems, RuntimePlanError{Code: "INVALID_LOG_LEVEL", Path: "log.level", Message: "invalid log level; current configuration retained"})
		}
	}
	pending := func(path string) {
		problems = append(problems, RuntimePlanError{Code: "PENDING_ADAPTER", Path: path, Message: "resource adapter has not been implemented for this configuration"})
	}
	keys := map[string]bool{}
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	var changed []string
	for key := range keys {
		if bytes.Equal(before[key], after[key]) {
			continue
		}
		switch key {
		case "log", "outbounds", "endpoints", "dns", "route", "inbounds", "http_clients", "certificate_providers", "ntp", "services":
			changed = append(changed, key)
		default:
			pending(key)
		}
	}
	// Stable components with captured graph dependencies need their own reverse
	// dependency adapters, even when their source text is unchanged.
	for index, endpoint := range options.Endpoints {
		switch endpoint.Type {
		case C.TypeWireGuard, C.TypeIKEv2Client, C.TypeOpenConnect, C.TypeOpenVPNClient, C.TypeMASQUEClient, C.TypeTailscale:
		default:
			pending(fmt.Sprintf("endpoints[%d]", index))
		}
		// WG physical identity and fixed-port overlap are classified by the pure
		// endpoint preflight and repeated against live owners before staging.
	}
	for _, item := range options.Services {
		if !bytes.Equal(before["services"], after["services"]) {
			if value, ok := item.Options.(*option.APIServiceOptions); ok && !adapter.RuntimeAPISecretValid(value.Secret) {
				pending("services.api.secret")
			}
		}
		if !adapter.RuntimeStableAPIService(item) {
			pending("services")
			break
		}
	}
	problems = append(problems, runtimeResourceEligibility(ctx, options)...)
	if policy == RuntimeClientImpactPolicyExplicit {
		problems = append(problems, runtimeClientCanaryProblems(ctx, options)...)
	}

	for i, inbound := range options.Inbounds {
		switch inbound.Type {
		case C.TypeSOCKS, C.TypeHTTP, C.TypeMixed, C.TypeTun:
		default:
			if policy != RuntimeClientImpactPolicyExplicit || !runtimeClientCanaryInbound(inbound) {
				pending(fmt.Sprintf("inbounds[%d].lifecycle", i))
			}
		}
		if httpOptions, ok := inbound.Options.(*option.HTTPInboundOptions); ok {
			for _, version := range httpOptions.Versions() {
				if version == 3 {
					pending(fmt.Sprintf("inbounds[%d].http3", i))
				}
			}
			if httpOptions.SetSystemProxy {
				pending(fmt.Sprintf("inbounds[%d].set_system_proxy", i))
			}
		}
		if mixed, ok := inbound.Options.(*option.HTTPMixedInboundOptions); ok && mixed.SetSystemProxy {
			pending(fmt.Sprintf("inbounds[%d].set_system_proxy", i))
		}
		if wrapper, ok := inbound.Options.(option.InboundTLSOptionsWrapper); ok {
			value := wrapper.TakeInboundTLSOptions()
			if value != nil && value.Enabled {
				if value.HasLegacyACME() {
					pending(fmt.Sprintf("inbounds[%d].tls.certificate_provider", i))
				}
				if value.Reality != nil && value.Reality.Enabled {
					pending(fmt.Sprintf("inbounds[%d].tls.reality", i))
				}
			}
		}
		encoded, err := json.MarshalContext(ctx, &inbound)
		if err != nil {
			pending(fmt.Sprintf("inbounds[%d]", i))
			continue
		}
		var fields map[string]stdjson.RawMessage
		if stdjson.Unmarshal(encoded, &fields) != nil {
			pending(fmt.Sprintf("inbounds[%d]", i))
			continue
		}
		for _, key := range []string{"domain_resolver", "detour"} {
			if len(fields[key]) != 0 && string(fields[key]) != "null" {
				pending(fmt.Sprintf("inbounds[%d].%s", i, key))
			}
		}
	}
	for i, outbound := range options.Outbounds {
		path := fmt.Sprintf("outbounds[%d]", i)
		switch outbound.Type {
		case C.TypeDirect, C.TypeSelector, C.TypeURLTest, C.TypeShadowsocks, C.TypeVMess, C.TypeVLESS, C.TypeTrojan, C.TypeAnyTLS, C.TypeSnell, C.TypeShadowTLS, C.TypeSSH, C.TypeHysteria, C.TypeTUIC, C.TypeNaive, C.TypeTor, C.TypeTailcat:
		case C.TypeHysteria2:
			value, ok := outbound.Options.(*option.Hysteria2OutboundOptions)
			if !ok || value == nil {
				pending(path)
			}
		case C.TypeSOCKS:
			if _, ok := outbound.Options.(*option.SOCKSOutboundOptions); !ok {
				pending(path)
				continue
			}
			// Supported UoT versions are synchronous framing over the same
			// retained stream; the constructor rejects unknown versions.
		case C.TypeHTTP:
			httpOptions, ok := outbound.Options.(*option.HTTPOutboundOptions)
			if !ok {
				pending(path)
				continue
			}
			// The selected TFO dependency joins original callbacks/racers.
			// DefaultDialer still requires numeric peers and Fallback=false.
			_ = httpOptions
		default:
			pending(path)
		}
	}
	if options.Route != nil {
		for index, source := range options.Route.RuleSet {
			if source.Type != "" && source.Type != C.RuleSetTypeInline && source.Type != C.RuleSetTypeLocal && source.Type != C.RuleSetTypeRemote {
				pending(fmt.Sprintf("route.rule_set[%d].source_producer", index))
			}
		}
	}
	if options.DNS != nil {
		for i, server := range options.DNS.Servers {
			path := fmt.Sprintf("dns.servers[%d]", i)
			switch server.Type {
			case C.DNSTypeUDP, C.DNSTypeTCP, C.DNSTypeTLS, C.DNSTypeHTTPS, C.DNSTypeQUIC, C.DNSTypeHTTP3, C.DNSTypeHosts, C.DNSTypeFakeIP, C.DNSTypeLocal, C.DNSTypeMDNS, C.DNSTypeDHCP, C.DNSTypeIKEv2, C.DNSTypeOpenConnect, C.DNSTypeOpenVPN, C.DNSTypeTailscale:
			default:
				pending(path)
			}

		}
	}
	var oldRoute, newRoute map[string]stdjson.RawMessage
	_ = stdjson.Unmarshal(before["route"], &oldRoute)
	_ = stdjson.Unmarshal(after["route"], &newRoute)
	for _, key := range []string{"find_process", "find_neighbor", "dhcp_lease_files", "auto_detect_interface", "override_android_vpn"} {
		if !bytes.Equal(oldRoute[key], newRoute[key]) && !(policy == RuntimeClientImpactPolicyExplicit && (key == "find_process" || key == "find_neighbor" || key == "dhcp_lease_files")) {
			pending("route." + key)
		}
	}
	sort.Strings(changed)
	sort.Slice(problems, func(i, j int) bool { return problems[i].Path < problems[j].Path })
	var impacts []RuntimeImpact
	for _, path := range changed {
		impact := RuntimeImpact{Path: path, UpdateClass: "LOCAL_REPLACE", Reason: "publish one validated runtime graph", AffectedSessionClasses: []string{"new admissions"}}
		if path == "log" && logToggleEligible {
			impact.UpdateClass = "IN_PLACE"
			impact.Reason = "switch the stable logger emission generation; retained loggers and subscriptions keep their owner"
			impact.AffectedSessionClasses = []string{"log emissions"}
		}
		if path == "services" {
			if dashboardChange == runtimeDashboardDetour {
				impact.Reason = "publish the Dashboard HTTP transport; in-flight downloads retain their original graph"
			} else {
				impact.Reason = "prepare a loopback API listener while retaining the original transaction recovery channel; authenticated channel handoff is separate from persistence"
				impact.AffectedSessionClasses = []string{"API streams on the replaced ingress"}
				if policy == RuntimeClientImpactPolicyExplicit {
					impact.ReconnectRequired = true
					impact.AffectedSessionClasses = append(impact.AffectedSessionClasses, "api_generation_handoff_v1")
					if dashboardChange == runtimeDashboardToggle {
						impact.AffectedSessionClasses = append(impact.AffectedSessionClasses, "dashboard updater")
					}
				}
			}
		}
		if path == "inbounds" {
			switch {
			case C.IsWindows && policy == RuntimeClientImpactPolicyExplicit && runtimeOnlyChangesTunExclusions(before["inbounds"], after["inbounds"]):
				impact.Reason = "update route exclusions on the existing Wintun adapter"
			case policy == RuntimeClientImpactPolicyExplicit && runtimeOnlyAddsClientCanary(before["inbounds"], after["inbounds"]):
				impact.Reason = "add a dedicated loopback UDP canary without replacing existing ingress"
			case policy == RuntimeClientImpactPolicyExplicit && runtimeOnlyRemovesClientCanary(before, after):
				impact.Reason = "retire the dedicated loopback UDP canary after publication without rebinding existing ingress"
				impact.retireClientCanary = true
			default:
				impact.ReconnectRequired = true
				impact.Reason = "local listener handoff may require exclusive socket rebind; compensation can require reconnect"
				impact.AffectedSessionClasses = []string{"changed ingress admissions", "affected UDP associations"}
				if policy == RuntimeClientImpactPolicyExplicit && runtimeClientTunInventoryChanged(before["inbounds"], after["inbounds"]) {
					impact.Reason = "replace the TUN device or original provider FD/settings; compensation cannot restore reset sessions"
					impact.AffectedSessionClasses = []string{"existing TUN TCP flows", "existing TUN UDP associations", "changed ingress admissions"}
				}
			}
		}
		if path == "http_clients" || path == "route" {
			impact.Reason = "replace captured HTTP, DNS and route consumers; admitted requests and bodies retain their original resource closure"
		}
		if path == "certificate_providers" {
			impact.Reason = "replace exact provider and TLS consumers; issuance, account and challenge/cache effects may remain after abort"
			impact.AffectedSessionClasses = []string{"new TLS admissions", "captured provider consumers", "dependent listener handoff"}
			impact.ReconnectRequired = len(options.Inbounds) != 0
		}
		if path == "ntp" {
			impact.Reason = "replace clock and captured TLS/HTTP consumers; synchronous certificate effects may bootstrap one private offset sample before publication"
			impact.AffectedSessionClasses = []string{"new clock consumers", "dependent listener handoff"}
			impact.ReconnectRequired = len(options.Inbounds) != 0
		}
		impacts = append(impacts, impact)
	}
	return impacts, problems
}

// Only disabled/enable toggles have a new structural log adapter. The concrete
// stable factory checks both sides against its original output/format custody.
func runtimeClientLogToggleEligible(ctx context.Context, before, after stdjson.RawMessage, policy RuntimeClientImpactPolicyVersion, factory log.Factory) bool {
	if policy != RuntimeClientImpactPolicyExplicit || factory == nil {
		return false
	}
	var oldLog, nextLog option.LogOptions
	if len(before) != 0 && stdjson.Unmarshal(before, &oldLog) != nil {
		return false
	}
	if len(after) != 0 && stdjson.Unmarshal(after, &nextLog) != nil {
		return false
	}
	// DisableColor is deliberately json:"-". Restore the same immutable
	// explicit host override on both decoded sides before factory eligibility.
	oldOptions, nextOptions := option.Options{Log: &oldLog}, option.Options{Log: &nextLog}
	runtimeResolveLogOverrides(ctx, &oldOptions)
	runtimeResolveLogOverrides(ctx, &nextOptions)
	return oldLog.Disabled != nextLog.Disabled && log.RuntimeOptionsEligible(factory, *oldOptions.Log) && log.RuntimeOptionsEligible(factory, *nextOptions.Log)
}

func runtimeClientTunInventoryChanged(before, after stdjson.RawMessage) bool {
	collect := func(raw stdjson.RawMessage) []byte {
		var items []map[string]stdjson.RawMessage
		if stdjson.Unmarshal(raw, &items) != nil {
			return nil
		}
		var selected []map[string]stdjson.RawMessage
		for _, item := range items {
			if string(item["type"]) == `"tun"` {
				selected = append(selected, item)
			}
		}
		encoded, _ := stdjson.Marshal(selected)
		return encoded
	}
	return !bytes.Equal(collect(before), collect(after))
}

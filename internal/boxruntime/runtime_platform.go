package boxruntime

import (
	"context"
	"fmt"
	"net"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/service"
)

// Existing legacy consumers keep their original provisioned-resource surface.
func runtimePlatformRequirementsAvailable(have, need route.RuntimeRequirements) bool {
	if need.Process && !have.Process && !runtimeCanPrepareProcessSearcher() || need.Neighbor && !have.Neighbor || need.WIFI && !have.WIFI {
		return false
	}
	files := make(map[string]bool, len(have.DHCPLeaseFiles))
	for _, path := range have.DHCPLeaseFiles {
		files[path] = true
	}
	for _, path := range need.DHCPLeaseFiles {
		if !files[path] {
			return false
		}
	}
	return true
}

func runtimePlatformRequirementsAvailableForPolicy(ctx context.Context, have, need route.RuntimeRequirements, policy RuntimeClientImpactPolicyVersion) bool {
	if policy == RuntimeClientImpactPolicyExplicit {
		return route.RuntimePlatformPreparationAvailable(ctx, have, need)
	}
	return runtimePlatformRequirementsAvailable(have, need)
}

func runtimeCanPrepareProcessSearcher() bool {
	return C.IsWindows || C.IsLinux && !C.IsAndroid || C.IsDarwin && !C.IsIos
}

// Named outbound interface policy is graph-private, but accepting an absent or
// down interface would defer failure until after publication. Consult the live
// monitor inventory without invoking an Update/callback from the planner.
func runtimeValidateBoundInterfaces(ctx context.Context, options option.Options, idleOutbounds map[string]bool) []RuntimePlanError {
	manager := service.FromContext[adapter.NetworkManager](ctx)
	present := make(map[string]bool)
	if manager != nil && manager.InterfaceFinder() != nil {
		for _, device := range manager.InterfaceFinder().Interfaces() {
			present[device.Name] = device.Flags&net.FlagUp != 0
		}
	}
	var problems []RuntimePlanError
	check := func(name, path string) {
		if name != "" && !present[name] {
			problems = append(problems, RuntimePlanError{Code: "INTERFACE_UNAVAILABLE", Path: path, Message: "requested outbound interface is absent or down; current configuration retained"})
		}
	}
	if options.Route != nil {
		check(options.Route.DefaultInterface, "route.default_interface")
	}
	for index, node := range options.Outbounds {
		if idleOutbounds[runtimeBoundOutboundName(index, node)] {
			continue
		}
		if value, ok := node.Options.(option.DialerOptionsWrapper); ok {
			check(value.TakeDialerOptions().BindInterface, fmt.Sprintf("outbounds[%d].bind_interface", index))
		}
	}
	for index, node := range options.Endpoints {
		if value, ok := node.Options.(option.DialerOptionsWrapper); ok {
			check(value.TakeDialerOptions().BindInterface, fmt.Sprintf("endpoints[%d].bind_interface", index))
		}
	}
	if options.DNS != nil {
		for index, node := range options.DNS.Servers {
			if value, ok := node.Options.(option.DialerOptionsWrapper); ok {
				check(value.TakeDialerOptions().BindInterface, fmt.Sprintf("dns.servers[%d].bind_interface", index))
			}
		}
	}
	return problems
}

func runtimeBoundOutboundName(index int, outbound option.Outbound) string {
	if outbound.Tag != "" {
		return "outbound:" + outbound.Tag
	}
	return fmt.Sprintf("outbound:%d", index)
}

// Only waive availability for reused bindings with no candidate references.
// The router's all-outbound dependency keeps its inventory alive. Its actual
// outbound references are its final outbound and the routing action targets.
func runtimeIdleBoundOutbounds(options option.Options, nodes []runtimegraph.DependencyNode, replaced map[string]bool) map[string]bool {
	var idle map[string]bool
	for index, outbound := range options.Outbounds {
		wrapper, bound := outbound.Options.(option.DialerOptionsWrapper)
		if !bound || wrapper.TakeDialerOptions().BindInterface == "" {
			continue
		}
		name := runtimeBoundOutboundName(index, outbound)
		if !replaced[name] {
			if idle == nil {
				idle = make(map[string]bool)
			}
			idle[name] = true
		}
	}
	if len(idle) == 0 {
		return nil
	}
	for _, node := range nodes {
		if node.Name != "route-router" {
			for _, dependency := range node.Dependencies {
				delete(idle, dependency)
			}
		}
	}
	options = runtimeResolveGraphDefaults(options)
	delete(idle, "outbound:"+options.Route.Final)
	for _, rule := range options.Route.Rules {
		action := rule.DefaultOptions.RuleAction
		if rule.Type == C.RuleTypeLogical {
			action = rule.LogicalOptions.RuleAction
		}
		delete(idle, "outbound:"+runtimeRuleOutboundTag(action))
	}
	for _, ruleSet := range options.Route.RuleSet {
		if ruleSet.Type == C.RuleSetTypeRemote {
			client, err := runtimeSourceClient(options, ruleSet.RemoteOptions)
			if err != nil {
				return nil
			}
			delete(idle, "outbound:"+client.Detour)
		}
	}
	return idle
}

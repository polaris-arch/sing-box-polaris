package boxruntime

import (
	"context"
	"fmt"
	"slices"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

// IKEv2, OpenVPN, OpenConnect and MASQUE endpoints that can stop their physical
// client and rebuild it under the same runtime resource.
type runtimeSystemHandoffEndpoint interface {
	Tag() string
	RuntimeCanHandoffSystem() bool
	RuntimeWaitHandoff(context.Context) error
	RuntimeSuspendPhysical(context.Context) error
	RuntimeRestorePhysical(context.Context) error
}

type runtimeSystemHandoffs struct {
	previous  []runtimeSystemHandoffEndpoint
	wait      map[string]bool
	conflicts map[string][]string
}

// Recompute the same transition at Plan and Stage. The old carrier matters
// even on a userspace-to-system transition: the server may allow only one
// connection for the local certificate or username.
func planRuntimeSystemHandoffs(goos string, policy RuntimeClientImpactPolicyVersion, before, after []option.Endpoint, replaced map[string]bool, current []*runtimeResource) (runtimeSystemHandoffs, error) {
	old := runtimeSystemHandoffOptions(before)
	next := runtimeSystemHandoffOptions(after)
	owned := make(map[string]runtimeSystemHandoffEndpoint)
	for _, participant := range runtimeClientEndpointParticipants(current) {
		if client, ok := participant.(runtimeSystemHandoffEndpoint); ok {
			owned[client.Tag()] = client
		}
	}
	var tags []string
	for tag := range old {
		tags = append(tags, tag)
	}
	for tag := range next {
		if _, loaded := old[tag]; !loaded {
			tags = append(tags, tag)
		}
	}
	slices.Sort(tags)
	plan := runtimeSystemHandoffs{wait: make(map[string]bool), conflicts: make(map[string][]string)}
	for _, tag := range tags {
		previous, from := old[tag]
		candidate, to := next[tag]
		if to && !replaced["endpoint:"+tag] {
			continue
		}
		if !previous.system && !candidate.system {
			continue
		}
		if previous.system && !C.RuntimeClientHandoff(goos, previous.endpointType, true) ||
			candidate.system && !C.RuntimeClientHandoff(goos, candidate.endpointType, true) ||
			policy != RuntimeClientImpactPolicyExplicit {
			return plan, runtimeEndpointRestart(tag, "system device handoff requires restart")
		}
		if from {
			client := owned[tag]
			if client == nil || !client.RuntimeCanHandoffSystem() {
				return plan, runtimeEndpointRestart(tag, "system device has no restorable owner")
			}
			plan.previous = append(plan.previous, client)
			for candidateTag, device := range next {
				if !replaced["endpoint:"+candidateTag] {
					continue
				}
				if candidateTag == tag || previous.system && device.system && previous.name != "" &&
					(device.name == "" || previous.name == device.name || goos == "windows" && strings.EqualFold(previous.name, device.name)) {
					plan.conflicts[tag] = append(plan.conflicts[tag], candidateTag)
				}
			}
			slices.Sort(plan.conflicts[tag])
		}
		if to {
			plan.wait[tag] = true
		}
	}
	return plan, nil
}

type runtimeSystemHandoffOption struct {
	endpointType string
	system       bool
	name         string
}

// Maps IKEv2 client, OpenVPN client, OpenConnect and MASQUE client endpoint
// tags to their type and system option.
func runtimeSystemHandoffOptions(endpoints []option.Endpoint) map[string]runtimeSystemHandoffOption {
	result := make(map[string]runtimeSystemHandoffOption)
	for i, endpoint := range endpoints {
		system, name, ok := runtimeSystemClientOptions(endpoint.Options)
		if !ok {
			continue
		}
		tag := endpoint.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		result[tag] = runtimeSystemHandoffOption{endpointType: endpoint.Type, system: system, name: name}
	}
	return result
}

func runtimeSystemClientOptions(value any) (system bool, name string, ok bool) {
	switch options := value.(type) {
	case *option.IKEv2ClientEndpointOptions:
		return common.PtrValueOrDefault(options).System, common.PtrValueOrDefault(options).Name, true
	case *option.OpenVPNClientEndpointOptions:
		return common.PtrValueOrDefault(options).System, common.PtrValueOrDefault(options).Name, true
	case *option.OpenConnectEndpointOptions:
		return common.PtrValueOrDefault(options).System, common.PtrValueOrDefault(options).Name, true
	case *option.MASQUEClientEndpointOptions:
		return common.PtrValueOrDefault(options).System, common.PtrValueOrDefault(options).Name, true
	default:
		return false, "", false
	}
}

func localEndpointInboundTags(options option.Options) (map[string]bool, error) {
	if options.Route == nil || len(options.Route.LocalEndpointInbound) == 0 {
		return nil, nil
	}
	selected := make(map[string]bool, len(options.Route.LocalEndpointInbound))
	for _, tag := range options.Route.LocalEndpointInbound {
		selected[tag] = false
	}
	for i, endpoint := range options.Endpoints {
		tag := endpoint.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		if _, listed := selected[tag]; !listed {
			continue
		}
		if localEndpointUsesSystemInterface(endpoint.Options) {
			return nil, fmt.Errorf("endpoints[%d]: a system interface cannot use local_endpoint_inbound", i)
		}
		selected[tag] = true
	}
	for i, tag := range options.Route.LocalEndpointInbound {
		if !selected[tag] {
			return nil, fmt.Errorf("local_endpoint_inbound[%d]: endpoint does not exist", i)
		}
	}
	return selected, nil
}

func localEndpointUsesSystemInterface(value any) bool {
	switch options := value.(type) {
	case *option.TailscaleEndpointOptions:
		return common.PtrValueOrDefault(options).SystemInterface
	case *option.WireGuardEndpointOptions:
		return common.PtrValueOrDefault(options).System
	case *option.IKEv2ServerEndpointOptions:
		return common.PtrValueOrDefault(options).System
	case *option.OpenVPNServerEndpointOptions:
		return common.PtrValueOrDefault(options).System
	case *option.MASQUEServerEndpointOptions:
		return common.PtrValueOrDefault(options).System
	default:
		system, _, _ := runtimeSystemClientOptions(value)
		return system
	}
}

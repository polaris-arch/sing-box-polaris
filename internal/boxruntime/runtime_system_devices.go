package boxruntime

import (
	"context"
	"fmt"
	"slices"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// IKEv2, OpenVPN, OpenConnect and MASQUE endpoints that can stop their physical
// client and rebuild it under the same runtime resource.
type runtimeSystemHandoffEndpoint interface {
	Tag() string
	RuntimeCanHandoffSystem() bool
	RuntimeSystemDeviceName() string
	RuntimeWaitHandoff(context.Context) error
	RuntimeSuspendPhysical(context.Context) error
	RuntimeRestorePhysical(context.Context) error
}

type runtimeSystemHandoffs struct {
	previous        []runtimeSystemHandoffEndpoint
	beforeWireGuard []runtimeSystemHandoffEndpoint
	wait            map[string]bool
	conflicts       map[string][]string
	names           map[string]string
}

// Recompute the same transition at Plan and Stage. The old carrier matters
// even on a userspace-to-system transition: the server may allow only one
// connection for the local certificate or username.
func planRuntimeSystemHandoffs(goos string, policy RuntimeClientImpactPolicyVersion, before, after []option.Endpoint, replaced map[string]bool, current []*runtimeResource) (runtimeSystemHandoffs, error) {
	old := runtimeSystemHandoffOptions(before)
	next := runtimeSystemHandoffOptions(after)
	wireGuard := make(map[string]string)
	for i, endpoint := range after {
		options, ok := endpoint.Options.(*option.WireGuardEndpointOptions)
		if !ok || !options.System || options.Name == "" {
			continue
		}
		tag := endpoint.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		if replaced["endpoint:"+tag] {
			wireGuard[tag] = options.Name
		}
	}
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
	plan := runtimeSystemHandoffs{wait: make(map[string]bool), conflicts: make(map[string][]string), names: make(map[string]string)}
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
			if previous.system {
				if assigned := client.RuntimeSystemDeviceName(); assigned != "" {
					previous.name = assigned
				}
				plan.names[tag] = previous.name
			}
			for candidateTag, device := range next {
				if !replaced["endpoint:"+candidateTag] {
					continue
				}
				if candidateTag == tag || previous.system && device.system &&
					runtimeSameSystemDeviceName(goos, previous.name, device.name) {
					plan.conflicts[tag] = append(plan.conflicts[tag], candidateTag)
				}
			}
			if previous.system {
				early := false
				for candidateTag, name := range wireGuard {
					if runtimeSameSystemDeviceName(goos, previous.name, name) {
						early = true
						plan.conflicts[tag] = append(plan.conflicts[tag], candidateTag)
					}
				}
				if early {
					plan.beforeWireGuard = append(plan.beforeWireGuard, client)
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

func runtimeSameSystemDeviceName(goos, a, b string) bool {
	return a != "" && b != "" && (a == b || goos == "windows" && strings.EqualFold(a, b))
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
		system, name, handoff := runtimeSystemDevice(endpoint.Options)
		if !handoff {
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

// Only the four client types participate in physical device handoff. All
// System endpoints bypass userspace local-inbound rules.
func runtimeSystemDevice(value any) (system bool, name string, handoff bool) {
	switch options := value.(type) {
	case *option.IKEv2ClientEndpointOptions:
		return options.System, options.Name, true
	case *option.OpenVPNClientEndpointOptions:
		return options.System, options.Name, true
	case *option.OpenConnectEndpointOptions:
		return options.System, options.Name, true
	case *option.MASQUEClientEndpointOptions:
		return options.System, options.Name, true
	case *option.TailscaleEndpointOptions:
		return options.SystemInterface, "", false
	case *option.WireGuardEndpointOptions:
		return options.System, "", false
	case *option.IKEv2ServerEndpointOptions:
		return options.System, "", false
	case *option.OpenVPNServerEndpointOptions:
		return options.System, "", false
	case *option.MASQUEServerEndpointOptions:
		return options.System, "", false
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
		if system, _, _ := runtimeSystemDevice(endpoint.Options); system {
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

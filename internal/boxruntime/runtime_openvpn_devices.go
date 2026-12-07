package boxruntime

import (
	"fmt"
	"slices"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	protocolOVPN "github.com/sagernet/sing-box/protocol/openvpn"
)

type runtimeOpenVPNSystemHandoffs struct {
	previous []*protocolOVPN.ClientEndpoint
	wait     map[string]bool
}

// Recompute the same transition at Plan and Stage. The old carrier matters
// even on a userspace-to-system transition: the server may allow only one
// connection for the local certificate or username.
func planRuntimeOpenVPNSystemHandoffs(policy RuntimeClientImpactPolicyVersion, before, after []option.Endpoint, replaced map[string]bool, current []*runtimeResource) (runtimeOpenVPNSystemHandoffs, error) {
	old := runtimeOpenVPNClientOptions(before)
	next := runtimeOpenVPNClientOptions(after)
	owned := make(map[string]*protocolOVPN.ClientEndpoint)
	for _, participant := range runtimeClientEndpointParticipants(current) {
		if client, ok := participant.(*protocolOVPN.ClientEndpoint); ok {
			owned[client.Tag()] = client
		}
	}
	var tags []string
	for tag := range old {
		tags = append(tags, tag)
	}
	for tag := range next {
		if old[tag] == nil {
			tags = append(tags, tag)
		}
	}
	slices.Sort(tags)
	plan := runtimeOpenVPNSystemHandoffs{wait: make(map[string]bool)}
	for _, tag := range tags {
		from, to := old[tag], next[tag]
		if to != nil && !replaced["endpoint:"+tag] {
			continue
		}
		if (from == nil || !from.System) && (to == nil || !to.System) {
			continue
		}
		if !C.IsLinux || policy != RuntimeClientImpactPolicyExplicit {
			return plan, runtimeEndpointRestart(tag, "system OpenVPN device handoff requires restart")
		}
		if from != nil {
			client := owned[tag]
			if client == nil || !client.RuntimeCanHandoffSystem() {
				return plan, runtimeEndpointRestart(tag, "system OpenVPN device has no restorable owner")
			}
			plan.previous = append(plan.previous, client)
		}
		if to != nil {
			plan.wait[tag] = true
		}
	}
	return plan, nil
}

func runtimeOpenVPNClientOptions(endpoints []option.Endpoint) map[string]*option.OpenVPNClientEndpointOptions {
	result := make(map[string]*option.OpenVPNClientEndpointOptions)
	for i, endpoint := range endpoints {
		options, ok := endpoint.Options.(*option.OpenVPNClientEndpointOptions)
		if !ok {
			continue
		}
		tag := endpoint.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		result[tag] = options
	}
	return result
}

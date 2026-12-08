package boxruntime

import (
	"context"
	"fmt"
	"slices"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// OpenVPN, OpenConnect and MASQUE endpoints that can stop their physical
// client and rebuild it under the same runtime resource.
type runtimeSystemHandoffEndpoint interface {
	Tag() string
	RuntimeCanHandoffSystem() bool
	RuntimeWaitHandoff(context.Context) error
	RuntimeSuspendPhysical(context.Context) error
	RuntimeRestorePhysical(context.Context) error
}

type runtimeSystemHandoffs struct {
	previous []runtimeSystemHandoffEndpoint
	wait     map[string]bool
}

// Recompute the same transition at Plan and Stage. The old carrier matters
// even on a userspace-to-system transition: the server may allow only one
// connection for the local certificate or username.
func planRuntimeSystemHandoffs(policy RuntimeClientImpactPolicyVersion, before, after []option.Endpoint, replaced map[string]bool, current []*runtimeResource) (runtimeSystemHandoffs, error) {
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
	plan := runtimeSystemHandoffs{wait: make(map[string]bool)}
	for _, tag := range tags {
		fromSystem, from := old[tag]
		toSystem, to := next[tag]
		if to && !replaced["endpoint:"+tag] {
			continue
		}
		if !fromSystem && !toSystem {
			continue
		}
		if !(C.IsLinux || C.IsDarwin && !C.IsIos) || policy != RuntimeClientImpactPolicyExplicit {
			return plan, runtimeEndpointRestart(tag, "system device handoff requires restart")
		}
		if from {
			client := owned[tag]
			if client == nil || !client.RuntimeCanHandoffSystem() {
				return plan, runtimeEndpointRestart(tag, "system device has no restorable owner")
			}
			plan.previous = append(plan.previous, client)
		}
		if to {
			plan.wait[tag] = true
		}
	}
	return plan, nil
}

// Maps OpenVPN client, OpenConnect and MASQUE client endpoint tags to their
// system option.
func runtimeSystemHandoffOptions(endpoints []option.Endpoint) map[string]bool {
	result := make(map[string]bool)
	for i, endpoint := range endpoints {
		var system bool
		switch options := endpoint.Options.(type) {
		case *option.OpenVPNClientEndpointOptions:
			system = options.System
		case *option.OpenConnectEndpointOptions:
			system = options.System
		case *option.MASQUEClientEndpointOptions:
			system = options.System
		default:
			continue
		}
		tag := endpoint.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		result[tag] = system
	}
	return result
}

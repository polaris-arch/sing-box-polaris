package boxruntime

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	protocolWG "github.com/sagernet/sing-box/protocol/wireguard"
)

type runtimeWireGuardHandoff struct {
	endpoint   *protocolWG.Endpoint
	sharedPeer bool
}

// Build the same finite inventory in Plan and Stage. Only exact published
// owners selected for handoff may release a name or listen port for reuse.
func runtimeWireGuardDeviceHandoffs(policy RuntimeClientImpactPolicyVersion, options []option.Endpoint, replaced map[string]bool, current, retained []*runtimeResource, initial bool) ([]runtimeWireGuardHandoff, error) {
	byTag := make(map[string]*option.WireGuardEndpointOptions)
	var tags []string
	for i, input := range options {
		if input.Type != C.TypeWireGuard {
			continue
		}
		config, ok := input.Options.(*option.WireGuardEndpointOptions)
		if !ok {
			return nil, errors.New("invalid WireGuard endpoint options")
		}
		tag := input.Tag
		if tag == "" {
			tag = fmt.Sprint(i)
		}
		byTag[tag] = config
		tags = append(tags, tag)
	}
	allowSystem := C.RuntimeClientHandoff(runtime.GOOS, C.TypeWireGuard, true) && policy == RuntimeClientImpactPolicyExplicit
	old := runtimeWireGuardParticipants(current)
	slices.SortFunc(old, func(a, b *protocolWG.Endpoint) int { return strings.Compare(a.Tag(), b.Tag()) })
	priorByTag := make(map[string]*protocolWG.Endpoint)
	var previous []runtimeWireGuardHandoff
	released := make(map[*protocolWG.Endpoint]bool)
	for _, prior := range old {
		system, oldName, _ := prior.RuntimePhysicalIdentity()
		tag := prior.Tag()
		next := byTag[tag]
		priorByTag[tag] = prior
		if next != nil && !replaced["endpoint:"+tag] {
			continue
		}
		if !system && (next == nil || !next.System) {
			if next != nil && prior.RuntimeSharesPeer(next) {
				if oldName != next.Name {
					return nil, runtimeEndpointRestart(tag, "WireGuard device identity changes require restart")
				}
				if policy != RuntimeClientImpactPolicyExplicit {
					return nil, runtimeEndpointRestart(tag, "replacing a WireGuard peer requires reconnect")
				}
				// Preserve the userspace name and fixed-port boundaries. Only a
				// system-device handoff releases its published port for reuse.
				previous = append(previous, runtimeWireGuardHandoff{endpoint: prior, sharedPeer: true})
			}
			continue
		}
		if !allowSystem || prior.RuntimeValidate() != nil {
			return nil, runtimeEndpointRestart(tag, "system WireGuard device handoff requires restart")
		}
		previous = append(previous, runtimeWireGuardHandoff{endpoint: prior})
		released[prior] = true
	}
	ports := make(map[uint16]bool)
	for _, owner := range runtimeWireGuardParticipants(retained) {
		_, _, port := owner.RuntimePhysicalIdentity()
		if port != 0 && !released[owner] {
			ports[port] = true
		}
	}
	for _, tag := range tags {
		if !replaced["endpoint:"+tag] {
			continue
		}
		next := byTag[tag]
		if next.System && !initial && !allowSystem {
			return nil, runtimeEndpointRestart(tag, "system WireGuard devices require restart")
		}
		if prior := priorByTag[tag]; prior != nil && !released[prior] {
			_, oldName, _ := prior.RuntimePhysicalIdentity()
			if oldName != next.Name {
				return nil, runtimeEndpointRestart(tag, "WireGuard device identity changes require restart")
			}
		}
		if port := next.ListenPort; port != 0 {
			if ports[port] {
				return nil, runtimeEndpointRestart(tag, "WireGuard fixed listen-port overlap requires restart")
			}
			ports[port] = true
		}
	}
	return previous, nil
}

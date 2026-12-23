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
	candidates []string
	deviceName string
	sharedPeer bool
	system     bool
}

// Build the same finite inventory in Plan and Stage. Only exact published
// owners selected for handoff may release a name or listen port for reuse.
func runtimeWireGuardDeviceHandoffs(policy RuntimeClientImpactPolicyVersion, options []option.Endpoint, replaced map[string]bool, current, retained []*runtimeResource, initial bool) ([]runtimeWireGuardHandoff, error) {
	byTag := make(map[string]*option.WireGuardEndpointOptions)
	var changedTags []string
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
		if replaced["endpoint:"+tag] {
			changedTags = append(changedTags, tag)
		}
	}
	allowSystem := C.RuntimeClientHandoff(runtime.GOOS, C.TypeWireGuard, true) && policy == RuntimeClientImpactPolicyExplicit
	clients := runtimeSystemHandoffOptions(options)
	old := runtimeWireGuardParticipants(current)
	published := make(map[*protocolWG.Endpoint]bool, len(old))
	for _, owner := range old {
		published[owner] = true
	}
	for _, owner := range runtimeWireGuardParticipants(retained) {
		if !published[owner] {
			old = append(old, owner)
		}
	}
	slices.SortFunc(old, func(a, b *protocolWG.Endpoint) int { return strings.Compare(a.Tag(), b.Tag()) })
	var previous []runtimeWireGuardHandoff
	for _, prior := range old {
		system, name, port, released := prior.RuntimePhysicalIdentity()
		if !published[prior] && released {
			continue
		}
		tag := prior.Tag()
		next := byTag[tag]
		canReplace := published[prior] && (next == nil || replaced["endpoint:"+tag])
		handoff := runtimeWireGuardHandoff{endpoint: prior, system: system || next != nil && next.System}
		for _, candidateTag := range changedTags {
			candidate := byTag[candidateTag]
			peer := prior.RuntimeSharesPeer(candidate)
			fixedPort := port != 0 && port == candidate.ListenPort
			fixedDevice := system && candidate.System && name != "" && name == candidate.Name
			sameSystemTag := published[prior] && (system || candidate.System) && tag == candidateTag
			if !peer && !fixedPort && !fixedDevice && !sameSystemTag {
				continue
			}
			if !canReplace {
				return nil, runtimeEndpointRestart(candidateTag, "WireGuard peer, listen port or device is still owned by another endpoint")
			}
			handoff.sharedPeer = handoff.sharedPeer || peer
			handoff.system = handoff.system || candidate.System
			handoff.candidates = append(handoff.candidates, candidateTag)
		}
		if canReplace && (handoff.system || len(handoff.candidates) > 0) {
			if system {
				handoff.deviceName = name
			}
			if handoff.system && (!allowSystem || prior.RuntimeValidate() != nil) {
				return nil, runtimeEndpointRestart(tag, "system WireGuard device handoff requires restart")
			}
			if policy != RuntimeClientImpactPolicyExplicit {
				return nil, runtimeEndpointRestart(tag, "replacing a WireGuard peer or fixed port requires reconnect")
			}
			if system && name != "" {
				for candidateTag, client := range clients {
					if replaced["endpoint:"+candidateTag] && client.system && runtimeSameSystemDeviceName(runtime.GOOS, name, client.name) {
						handoff.candidates = append(handoff.candidates, candidateTag)
					}
				}
				slices.Sort(handoff.candidates)
			}
			previous = append(previous, handoff)
		}
	}
	ports := make(map[uint16]bool)
	for _, tag := range changedTags {
		next := byTag[tag]
		if next.System && !initial && !allowSystem {
			return nil, runtimeEndpointRestart(tag, "system WireGuard devices require restart")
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

package boxruntime

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	protocolOC "github.com/sagernet/sing-box/protocol/openconnect"
	protocolTor "github.com/sagernet/sing-box/protocol/tor"
	"github.com/sagernet/sing-openconnect"
)

func TestRuntimePersistentTorPresenceDoesNotRequireReplacement(t *testing.T) {
	options := option.Options{Outbounds: []option.Outbound{{Type: C.TypeTor, Tag: "tor", Options: &option.TorOutboundOptions{DataDirectory: "private-state"}}}}
	if problems := runtimeNodeReplacementProblems(options, map[string]bool{}, nil, nil, nil); len(problems) != 0 {
		t.Fatal("unchanged Tor owner rejected", problems)
	}
	problems := runtimeNodeReplacementProblems(options, map[string]bool{"outbound:tor": true}, nil, nil, nil)
	if len(problems) != 1 || problems[0].Code != "RESTART_REQUIRED" || problems[0].Path != "outbounds[0].data_directory" {
		t.Fatal(problems)
	}
	options.Outbounds[0].Options = &option.TorOutboundOptions{}
	if problems := runtimeNodeReplacementProblems(options, map[string]bool{"outbound:tor": true}, nil, nil, nil); len(problems) != 0 {
		t.Fatal("private temporary Tor rejected", problems)
	}
}

func TestRuntimeTorSerialReplacementPolicy(t *testing.T) {
	previous := &protocolTor.Outbound{}
	current := []*runtimeResource{{components: map[string]*runtimeComponent{"outbound:tor": {outbound: previous}}}}
	replaced := map[string]bool{"outbound:tor": true}
	options := option.Options{Outbounds: []option.Outbound{{Type: C.TypeTor, Tag: "tor", Options: &option.TorOutboundOptions{DataDirectory: "private-state"}}}}
	torHandoffs := runtimeTorHandoffs(RuntimeClientImpactPolicyExplicit, options, replaced, current)
	if len(torHandoffs) != 1 || torHandoffs["tor"] != previous {
		t.Fatal("exclusive Tor replacement did not stop its current process", torHandoffs)
	}
	if problems := runtimeNodeReplacementProblems(options, replaced, current, nil, torHandoffs); len(problems) != 0 {
		t.Fatal("serial Tor replacement still requires restart", problems)
	}
	// An older client cannot report the reconnect; a new tag has no process to stop.
	for _, test := range []struct {
		policy  RuntimeClientImpactPolicyVersion
		current []*runtimeResource
	}{{RuntimeClientImpactPolicyLegacy, current}, {RuntimeClientImpactPolicyExplicit, nil}} {
		torHandoffs = runtimeTorHandoffs(test.policy, options, replaced, test.current)
		problems := runtimeNodeReplacementProblems(options, replaced, test.current, nil, torHandoffs)
		if len(torHandoffs) != 0 || len(problems) != 1 || problems[0].Path != "outbounds[0].data_directory" {
			t.Fatal(torHandoffs, problems)
		}
	}
	// A private temporary process keeps overlapping its replacement.
	options.Outbounds[0].Options = &option.TorOutboundOptions{}
	torHandoffs = runtimeTorHandoffs(RuntimeClientImpactPolicyExplicit, options, replaced, current)
	if problems := runtimeNodeReplacementProblems(options, replaced, current, nil, torHandoffs); len(torHandoffs) != 0 || len(problems) != 0 {
		t.Fatal(torHandoffs, problems)
	}
}

func TestRuntimeSystemOpenConnectKeepsCredentialAndPortPolicy(t *testing.T) {
	value := &option.OpenConnectEndpointOptions{System: true}
	options := option.Options{Endpoints: []option.Endpoint{{Type: C.TypeOpenConnect, Tag: "oc", Options: value}}}
	replaced := map[string]bool{"endpoint:oc": true}
	if problems := runtimeNodeReplacementProblems(options, replaced, nil, nil, nil); len(problems) != 0 {
		t.Fatal("system device replacement belongs to the device handoff plan", problems)
	}
	// The fixed DTLS port needs its own handoff entry; without one it keeps
	// its restart.
	value.DTLSLocalPort = 4443
	problems := runtimeNodeReplacementProblems(options, replaced, nil, nil, nil)
	if len(problems) != 1 || problems[0].Path != "endpoints[0].dtls_local_port" {
		t.Fatal(problems)
	}
}

func TestRuntimeOpenConnectFixedDTLSPortWithoutLiveOwner(t *testing.T) {
	value := &option.OpenConnectEndpointOptions{DTLSLocalPort: 4443}
	options := option.Options{Endpoints: []option.Endpoint{{Type: C.TypeOpenConnect, Tag: "oc", Options: value}}}
	replaced := map[string]bool{"endpoint:oc": true}
	handoffs := runtimeOpenConnectHandoffs(RuntimeClientImpactPolicyExplicit, options, replaced, nil, nil)
	if problems := runtimeNodeReplacementProblems(options, replaced, nil, handoffs, nil); len(problems) != 0 || handoffs["oc"].previous != nil {
		t.Fatal("a fixed DTLS port no live client owns needs no restart", handoffs, problems)
	}
	// The admitted port does not hide the consumed HOTP counter of an existing tag.
	value.Token = &option.OpenConnectTokenOptions{Mode: openconnect.TokenModeHOTP}
	current := []*runtimeResource{{components: map[string]*runtimeComponent{"endpoint:oc": {endpoint: &protocolOC.Endpoint{}}}}}
	handoffs = runtimeOpenConnectHandoffs(RuntimeClientImpactPolicyExplicit, options, replaced, current, nil)
	problems := runtimeNodeReplacementProblems(options, replaced, current, handoffs, nil)
	if len(problems) != 1 || problems[0].Path != "endpoints[0].token.counter" {
		t.Fatal(problems)
	}
	// Two candidates cannot bind one port.
	value.Token = nil
	options.Endpoints = append(options.Endpoints, option.Endpoint{Type: C.TypeOpenConnect, Tag: "other", Options: value})
	replaced["endpoint:other"] = true
	handoffs = runtimeOpenConnectHandoffs(RuntimeClientImpactPolicyExplicit, options, replaced, nil, nil)
	if problems := runtimeNodeReplacementProblems(options, replaced, nil, handoffs, nil); len(problems) != 2 {
		t.Fatal(handoffs, problems)
	}
}

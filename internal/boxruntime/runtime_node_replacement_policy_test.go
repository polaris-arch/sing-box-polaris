package boxruntime

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestRuntimePersistentTorPresenceDoesNotRequireReplacement(t *testing.T) {
	options := option.Options{Outbounds: []option.Outbound{{Type: C.TypeTor, Tag: "tor", Options: &option.TorOutboundOptions{DataDirectory: "private-state"}}}}
	if problems := runtimeNodeReplacementProblems(options, map[string]bool{}, nil, nil); len(problems) != 0 {
		t.Fatal("unchanged Tor owner rejected", problems)
	}
	problems := runtimeNodeReplacementProblems(options, map[string]bool{"outbound:tor": true}, nil, nil)
	if len(problems) != 1 || problems[0].Code != "RESTART_REQUIRED" || problems[0].Path != "outbounds[0].data_directory" {
		t.Fatal(problems)
	}
	options.Outbounds[0].Options = &option.TorOutboundOptions{}
	if problems := runtimeNodeReplacementProblems(options, map[string]bool{"outbound:tor": true}, nil, nil); len(problems) != 0 {
		t.Fatal("private temporary Tor rejected", problems)
	}
}

func TestRuntimeSystemOpenConnectKeepsCredentialAndPortPolicy(t *testing.T) {
	value := &option.OpenConnectEndpointOptions{System: true}
	options := option.Options{Endpoints: []option.Endpoint{{Type: C.TypeOpenConnect, Tag: "oc", Options: value}}}
	replaced := map[string]bool{"endpoint:oc": true}
	if problems := runtimeNodeReplacementProblems(options, replaced, nil, nil); len(problems) != 0 {
		t.Fatal("system device replacement belongs to the device handoff plan", problems)
	}
	// Stopping the old device does not carry a fixed DTLS port or a consumed
	// HOTP counter across; those combinations keep their restart.
	value.DTLSLocalPort = 4443
	problems := runtimeNodeReplacementProblems(options, replaced, nil, nil)
	if len(problems) != 1 || problems[0].Path != "endpoints[0].dtls_local_port" {
		t.Fatal(problems)
	}
}

package openconnect

import (
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-openconnect"
)

func TestRuntimeReplacementProblemIsReplacementOnlyPolicy(t *testing.T) {
	if field, _ := RuntimeReplacementProblem(option.OpenConnectEndpointOptions{}); field != "" {
		t.Fatal("ordinary userspace client rejected")
	}
	configured := option.OpenConnectEndpointOptions{}
	configured.DTLSLocalPort = 443
	if field, _ := RuntimeReplacementProblem(configured); field != "dtls_local_port" {
		t.Fatal("fixed-port replacement not identified")
	}
	configured.NoUDP = true
	if field, _ := RuntimeReplacementProblem(configured); field != "" {
		t.Fatalf("CSTP-only replacement does not use the saved DTLS port, got %q", field)
	}
	configured.Token = &option.OpenConnectTokenOptions{Mode: openconnect.TokenModeHOTP}
	if field, _ := RuntimeReplacementProblem(configured); field != "token.counter" {
		t.Fatalf("CSTP-only replacement must still protect the consumed HOTP counter, got %q", field)
	}
	// Constructor admission is independent: this helper is called by the actual
	// replacement census, never simply because the option is present initially.
}

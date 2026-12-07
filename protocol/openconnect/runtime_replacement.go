package openconnect

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-openconnect"
)

// Describes ownership constraints for a new instance in a live graph. Cold
// startup and unchanged retained endpoints do not use this check.
func RuntimeReplacementProblem(options option.OpenConnectEndpointOptions) (field, reason string) {
	if options.System {
		return "system", "system device handoff requires restart"
	}
	if !options.NoUDP && options.DTLSLocalPort != 0 {
		return "dtls_local_port", "fixed DTLS port coexistence requires restart"
	}
	if options.Token != nil && options.Token.Mode == openconnect.TokenModeHOTP {
		return "token.counter", "live consumed HOTP counter handoff requires restart"
	}
	return "", ""
}

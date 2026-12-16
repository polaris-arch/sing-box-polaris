package constant

// Reports whether a runtime edit can hand off the physical client of an
// endpoint on goos instead of restarting it. Linux, Android and macOS hand
// off every client. A wintun adapter admits one session and its creator
// removes it on close, so Windows hands off only the IKEv2, OpenVPN and
// OpenConnect system devices like a Linux TUN or a macOS utun; its userspace
// clients, WireGuard and MASQUE devices and every iOS client keep the restart.
func RuntimeClientHandoff(goos, endpointType string, system bool) bool {
	switch goos {
	case "linux", "android", "darwin":
		return true
	case "windows":
		return system && (endpointType == TypeIKEv2Client || endpointType == TypeOpenVPNClient || endpointType == TypeOpenConnect)
	}
	return false
}

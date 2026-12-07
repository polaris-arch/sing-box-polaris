package option

// WindowsDirectoryEmptyStandaloneVersion starts a protected standalone run
// with an empty Tailscale inventory, then binds added children to that run.
const WindowsDirectoryEmptyStandaloneVersion = 2

// A Windows launch envelope opts into the separately mapped cooperative domain.
// It does not attest executable identity; the host still validates native birth.
// Old strict decoders reject this field instead of silently using managed paths.
type WindowsDirectoryOptions struct {
	Version        int    `json:"version"`
	Root           string `json:"root"`
	RunNonce       string `json:"run_nonce"`
	ExpectedSource string `json:"expected_source"`
}

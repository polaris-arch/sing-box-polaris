//go:build with_tailscale && (!linux || android)

package tailscale

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
)

func newSystemExitRoute(scope *adapter.Scope, device tun.Tun) (func(bool, bool) error, error) {
	return nil, nil
}

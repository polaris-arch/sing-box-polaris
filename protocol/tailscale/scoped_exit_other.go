//go:build with_tailscale && ((!linux && !darwin) || android || ios)

package tailscale

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
)

func newSystemExitRoute(scope *adapter.Scope, device tun.Tun) (*scopedExitRoute, error) {
	return nil, nil
}

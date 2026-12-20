//go:build with_tailscale && darwin && !ios

package tailscale

import (
	"errors"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
)

func newSystemExitRoute(_ *adapter.Scope, device tun.Tun) (*scopedExitRoute, error) {
	native, ok := device.(*tun.NativeTun)
	if !ok {
		return nil, errors.New("scoped Tailscale exit requires a native utun")
	}
	closed, result := native.ScopedDefaultRoutesRetirement()
	return &scopedExitRoute{set: native.SetScopedDefaultRoutes, closed: closed, result: result}, nil
}

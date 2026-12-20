//go:build !linux || android

package dialer

import (
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
)

func (d *DefaultDialer) multicastControl(M.Socksaddr, control.Func) control.Func {
	return nil
}

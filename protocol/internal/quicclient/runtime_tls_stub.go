//go:build !with_quic

package quicclient

import (
	"errors"

	"github.com/sagernet/sing-box/common/tls"
)

func (owner *Runtime) GuardTLS(config tls.Config) (tls.Config, error) {
	return nil, errors.New("ordinary QUIC runtime requires with_quic")
}

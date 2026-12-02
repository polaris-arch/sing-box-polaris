//go:build !darwin || ios || !cgo

package local

import (
	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
	"github.com/sagernet/sing/common/logger"
)

type darwinRuleMetadata struct{}

func (*darwinRuleMetadata) configuration(string, int, logger.Logger) *systemconfig.Config {
	return unknownRuleConfiguration
}
func (*darwinRuleMetadata) reset()       {}
func (*darwinRuleMetadata) close() error { return nil }

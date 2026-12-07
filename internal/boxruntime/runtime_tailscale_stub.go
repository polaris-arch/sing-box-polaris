//go:build !with_tailscale

package boxruntime

import (
	"context"

	"github.com/sagernet/sing-box/option"
)

var runtimeTailscaleHotFeatures []string

type runtimeTailscaleEndpointTransaction struct{}

func (s *Box) stageRuntimeTailscaleEndpoints(context.Context, *preparedRuntimeGraph, []*runtimeResource, []*runtimeResource) (*runtimeTailscaleEndpointTransaction, error) {
	return nil, nil
}
func (t *runtimeTailscaleEndpointTransaction) preparePublication() error { return nil }
func (t *runtimeTailscaleEndpointTransaction) publish()                  {}
func (t *runtimeTailscaleEndpointTransaction) retiringNative() bool      { return false }
func (t *runtimeTailscaleEndpointTransaction) waitNativeRetirements(context.Context) error {
	return nil
}
func (t *runtimeTailscaleEndpointTransaction) compensate() error { return nil }
func (s *Box) preflightRuntimeTailscaleEndpoints(option.Options, runtimeReplacementLookup) error {
	return nil
}

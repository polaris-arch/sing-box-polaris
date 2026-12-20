//go:build windows

package directorywindows

import (
	"context"
	"errors"
	"path/filepath"
	"runtime/debug"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// PreparePhysicalChildActivation binds a runtime child's full directory
// projection. A v2 standalone run keeps the authority established at startup.
// Its child gets a new mapping and retains its own retirement binding.
func PreparePhysicalChildActivation(ctx context.Context, options option.Options, poisonRoot func(string) error) (context.Context, error) {
	info, _ := debug.ReadBuildInfo()
	return preparePhysicalChildActivationWithSource(ctx, options, poisonRoot, C.SourceRevision, info)
}

func preparePhysicalChildActivationWithSource(ctx context.Context, options option.Options, poisonRoot func(string) error, source string, info *debug.BuildInfo) (context.Context, error) {
	if envelope := options.PolarisWindowsDirectory; envelope != nil && envelope.Version == option.WindowsDirectoryEmptyStandaloneVersion {
		validated, err := validateWindowsActivationOptions(ctx, options, source, info, option.WindowsDirectoryEmptyStandaloneVersion)
		if err != nil {
			return nil, err
		}
		domain := adapter.TailscaleDirectoryDomainFromContext(ctx)
		mapping := adapter.TailscaleDirectoryMappingFromContext(ctx)
		if !domain.Active() || mapping == nil || mapping.Domain() != domain ||
			adapter.TailscaleWindowsStartupRootFromContext(ctx) != envelope.Root ||
			domain.OwnerNonce() != envelope.RunNonce || domain.LogicalRoot() != filepath.Join(envelope.Root, "tailscale") {
			return nil, errors.New("standalone Tailscale directory authority changed")
		}
		// The validated projection already requires unique state leaf paths and
		// the same path constraints used by NewTailscaleDirectoryMapping.
		childMapping, err := adapter.NewTailscaleDirectoryMapping(domain, validated.inputs)
		if err != nil {
			return nil, err
		}
		return adapter.ContextWithTailscaleDirectoryMapping(ctx, childMapping), nil
	}
	if _, err := validateWindowsActivationOptions(ctx, options, source, info, 1); err != nil {
		return nil, err
	}
	ctx = adapter.ContextWithTailscaleDirectoryDomain(ctx, nil)
	ctx = adapter.ContextWithTailscaleDirectoryMapping(ctx, nil)
	ctx = context.WithValue(ctx, preparedActivationKey{}, (*PreparedActivation)(nil))
	prepared, err := prepareActivationWithSource(ctx, options, poisonRoot, source, info)
	if err != nil {
		return nil, err
	}
	// Consume exactly this new token against the same complete projection.
	if err := validatePreparedActivation(prepared, options, source, info, true); err != nil {
		return nil, err
	}
	return prepared, nil
}

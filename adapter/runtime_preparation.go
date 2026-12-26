package adapter

import (
	"context"
	"time"
)

type (
	runtimePreparationKey    struct{}
	runtimeDNSPreparationKey struct{}
)

// RuntimeDNSPreparation provides the DNS timeout and the retained route owner
// used to read rule sets before the candidate is published.
type RuntimeDNSPreparation struct {
	Timeout       time.Duration
	RuleSetRouter Router
	RuleSetOwner  RuntimeResourceSource
}

// ContextWithRuntimePreparation marks privately staged constructors. It never
// grants publication authority; each producer still needs explicit activation.
func ContextWithRuntimePreparation(ctx context.Context) context.Context {
	return context.WithValue(ctx, runtimePreparationKey{}, true)
}

func IsRuntimePreparation(ctx context.Context) bool {
	prepared, _ := ctx.Value(runtimePreparationKey{}).(bool)
	return prepared
}

// ContextWithRuntimeDNSPreparation carries the staging graph's DNS settings.
// The source returns empty settings after preparation ends.
func ContextWithRuntimeDNSPreparation(ctx context.Context, settings func() RuntimeDNSPreparation) context.Context {
	return context.WithValue(ctx, runtimeDNSPreparationKey{}, settings)
}

func RuntimeDNSPreparationFromContext(ctx context.Context) RuntimeDNSPreparation {
	if settings, _ := ctx.Value(runtimeDNSPreparationKey{}).(func() RuntimeDNSPreparation); settings != nil {
		return settings()
	}
	return RuntimeDNSPreparation{}
}

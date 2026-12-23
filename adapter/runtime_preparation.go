package adapter

import (
	"context"
	"time"
)

type runtimePreparationKey struct{}
type runtimePreparationDNSQueryTimeoutKey struct{}

// ContextWithRuntimePreparation marks privately staged constructors. It never
// grants publication authority; each producer still needs explicit activation.
func ContextWithRuntimePreparation(ctx context.Context) context.Context {
	return context.WithValue(ctx, runtimePreparationKey{}, true)
}

func IsRuntimePreparation(ctx context.Context) bool {
	prepared, _ := ctx.Value(runtimePreparationKey{}).(bool)
	return prepared
}

// ContextWithRuntimePreparationDNSQueryTimeout carries the staging graph's DNS
// default. The source returns zero after preparation ends.
func ContextWithRuntimePreparationDNSQueryTimeout(ctx context.Context, timeout func() time.Duration) context.Context {
	return context.WithValue(ctx, runtimePreparationDNSQueryTimeoutKey{}, timeout)
}

func RuntimePreparationDNSQueryTimeout(ctx context.Context) time.Duration {
	if timeout, _ := ctx.Value(runtimePreparationDNSQueryTimeoutKey{}).(func() time.Duration); timeout != nil {
		return timeout()
	}
	return 0
}

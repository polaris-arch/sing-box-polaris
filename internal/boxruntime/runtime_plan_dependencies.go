package boxruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
)

func runtimeDependencyCohorts(ctx context.Context, options option.Options) ([]runtimegraph.Cohort, map[string]runtimeNodeOptions, error) {
	nodes, configs, err := runtimeConfigNodes(ctx, runtimeResolveGraphDefaults(options))
	if err != nil {
		return nil, nil, err
	}
	cohorts, err := runtimegraph.DependencyCohorts(nodes)
	if err != nil {
		return nil, nil, err
	}
	return cohorts, configs, nil
}

// Frozen external source content is bound separately from the dependency
// condensation so a same-path source edit changes the receipt.
func runtimePlannedDependencyDigest(cohorts []runtimegraph.Cohort, sourceDigest string) string {
	hash := sha256.New()
	runtimegraph.HashField(hash, "runtime-dependencies-v1")
	runtimegraph.HashField(hash, sourceDigest)
	runtimegraph.HashField(hash, strconv.Itoa(len(cohorts)))
	for _, cohort := range cohorts {
		runtimegraph.HashField(hash, cohort.Fingerprint)
		runtimegraph.HashField(hash, strconv.Itoa(len(cohort.Dependencies)))
		for _, dependency := range cohort.Dependencies {
			runtimegraph.HashField(hash, strconv.Itoa(dependency))
		}
	}
	return hex.EncodeToString(hash.Sum(nil))
}

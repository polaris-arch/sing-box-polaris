package boxruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/sagernet/sing-box/internal/runtimegraph"
)

// Derive the physical replacements once from the same host inputs as the
// dependency receipt. Binding trust roots changes fingerprints, not edges.
func runtimeReplacementNames(nodes []runtimegraph.DependencyNode, configs map[string]runtimeNodeOptions, intents []RuntimeSelectorIntent, rootDigest [32]byte, current []*runtimeResource) (map[string]bool, error) {
	runtimeBindRootFingerprints(nodes, configs, rootDigest)
	cohorts, err := runtimegraph.DependencyCohorts(nodes)
	if err != nil {
		return nil, err
	}
	// Explicit intents replace their cohorts regardless of fingerprint. The
	// dependency reuse check propagates that replacement to their consumers.
	selected := make(map[string]bool)
	for _, intent := range intents {
		selected["outbound:"+intent.Group] = true
	}
	byFingerprint := make(map[string]*runtimeResource)
	for _, resource := range current {
		byFingerprint[resource.fingerprint] = resource
	}
	reused := make([]*runtimeResource, len(cohorts))
	replace := make(map[string]bool)
	for index, cohort := range cohorts {
		hash := sha256.New()
		runtimegraph.HashField(hash, cohort.Fingerprint)
		eligible := true
		for _, name := range cohort.Members {
			if selected[name] {
				eligible = false
			}
		}
		for _, dependency := range cohort.Dependencies {
			if reused[dependency] == nil {
				eligible = false
				continue
			}
			runtimegraph.HashField(hash, fmt.Sprint(reused[dependency].id.Sequence))
		}
		if eligible {
			reused[index] = byFingerprint[hex.EncodeToString(hash.Sum(nil))]
		}
		for _, name := range cohort.Members {
			if reused[index] == nil {
				replace[name] = true
			}
		}
	}
	return replace, nil
}

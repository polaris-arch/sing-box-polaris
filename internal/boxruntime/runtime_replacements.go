package boxruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

type runtimeReplacementLookup func(current []*runtimeResource) (map[string]bool, error)

func runtimePlanReplacementLookup(ctx context.Context, options option.Options, intents []RuntimeSelectorIntent, rootDigest [32]byte) runtimeReplacementLookup {
	var cohorts []runtimegraph.Cohort
	return func(current []*runtimeResource) (map[string]bool, error) {
		// A service registry can supply live platform and network inputs. Keep
		// sampling them at every preflight when the caller provides one.
		if service.RegistryFromContext(ctx) != nil {
			return runtimeReplacementNames(ctx, options, intents, rootDigest, current)
		}
		if cohorts == nil {
			var err error
			cohorts, err = runtimeReplacementCohorts(ctx, options, intents, rootDigest)
			if err != nil {
				return nil, err
			}
		}
		return runtimeReplacementNamesForCohorts(cohorts, intents, current), nil
	}
}

// The same immutable cohort fingerprints and dependency resource identities used
// by construction decide whether a physical node is actually replaced. Merely
// being present in a candidate is not a replacement.
func runtimeReplacementNames(ctx context.Context, options option.Options, intents []RuntimeSelectorIntent, rootDigest [32]byte, current []*runtimeResource) (map[string]bool, error) {
	cohorts, err := runtimeReplacementCohorts(ctx, options, intents, rootDigest)
	if err != nil {
		return nil, err
	}
	return runtimeReplacementNamesForCohorts(cohorts, intents, current), nil
}

func runtimeReplacementCohorts(ctx context.Context, options option.Options, intents []RuntimeSelectorIntent, rootDigest [32]byte) ([]runtimegraph.Cohort, error) {
	nodes, configs, err := runtimeConfigNodes(ctx, runtimeResolveGraphDefaults(options))
	if err != nil {
		return nil, err
	}
	runtimeBindRootFingerprints(nodes, configs, rootDigest)
	runtimeBindSelectorIntentFingerprints(nodes, intents)
	return runtimegraph.DependencyCohorts(nodes)
}

func runtimeReplacementNamesForCohorts(cohorts []runtimegraph.Cohort, intents []RuntimeSelectorIntent, current []*runtimeResource) map[string]bool {
	// Explicit selector intents always create a fresh selection generation. Do
	// not claim its downstream closure can reuse an existing physical resource.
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
	return replace
}

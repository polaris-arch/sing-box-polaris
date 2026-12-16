package boxruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json"
)

func runtimeHasRemoteSources(options option.Options) bool {
	if options.Route != nil {
		for _, source := range options.Route.RuleSet {
			if source.Type == C.RuleSetTypeRemote {
				return true
			}
		}
	}
	return false
}

// Remote bytes are explicitly fetched through the retained CURRENT revision,
// then bound immutably to the candidate. This avoids a fictitious candidate
// graph with placeholder rules or a process-default network fallback. Retained
// sources are not fetched, so only a fetch needs its HTTP client unchanged.
func (s *Box) prepareRuntimeSourceDownload(expected RuntimeIdentity, candidate []byte, options option.Options) (*runtimeSourceDownloadSession, *RuntimePlanError) {
	c := s.runtime
	reject := func(code, message string) (*runtimeSourceDownloadSession, *RuntimePlanError) {
		return nil, &RuntimePlanError{Code: code, Path: "route.rule_set", Message: message}
	}
	c.access.Lock()
	if c.stopped || c.active != expected {
		c.access.Unlock()
		return reject("STALE_REVISION", "active configuration changed before source preparation")
	}
	before := append([]byte(nil), c.canonical...)
	previous := make(map[string]runtimeSourceSnapshot, len(c.currentSources))
	for _, source := range c.currentSources {
		source.content = append([]byte(nil), source.content...)
		previous[source.identity] = source
	}
	c.access.Unlock()
	lease, err := c.store.Acquire()
	if err != nil {
		return reject("SOURCE_PREPARATION_UNAVAILABLE", "source download graph is unavailable")
	}
	view, ok := lease.View().(*runtimeView)
	if !ok || view.identity != expected.graphRevision() {
		lease.Release()
		return reject("STALE_REVISION", "source download graph changed")
	}
	id := view.componentIDs["http-manager"]
	c.access.Lock()
	resource := c.catalog[id]
	c.access.Unlock()
	if resource == nil || view.httpClients == nil {
		lease.Release()
		return reject("SOURCE_PREPARATION_UNAVAILABLE", "retained source HTTP owner is unavailable")
	}
	hash := sha256.New()
	runtimegraph.HashField(hash, "active-source-download-v1")
	runtimegraph.HashField(hash, fmt.Sprint(id.Incarnation, ":", id.Sequence))
	runtimegraph.HashField(hash, resource.fingerprint)
	if options.Route != nil {
		for _, source := range options.Route.RuleSet {
			if source.Type != C.RuleSetTypeRemote {
				continue
			}
			encoded, encodeErr := json.Marshal(source.RemoteOptions.HTTPClient)
			if encodeErr != nil {
				lease.Release()
				return reject("INVALID_SOURCE", "source HTTP selection is invalid")
			}
			runtimegraph.HashField(hash, string(encoded))
		}
	}
	var once sync.Once
	session := &runtimeSourceDownloadSession{ctx: adapter.ContextWithRuntimeLease(c.ctx, lease), candidateDigest: runtimeDigest(candidate), dependencyDigest: hex.EncodeToString(hash.Sum(nil)), previous: previous}
	session.resolve = func(_ context.Context, source option.RuleSet) (http.RoundTripper, error) {
		restart := func(message string) (http.RoundTripper, error) {
			return nil, &runtimeEndpointRestartRequiredError{RuntimePlanError{Code: "RESTART_REQUIRED", Path: "route.rule_set", Message: message}}
		}
		tag := ""
		value := source.RemoteOptions.HTTPClient
		if source.RemoteOptions.HasLegacyDownloadDetour() || (value != nil && !value.IsEmpty() && value.Tag == "") {
			return restart("inline source download transports are outside this runtime capability")
		}
		if value != nil {
			tag = value.Tag
		}
		if !bytes.Equal(before, candidate) {
			var current option.Options
			if err := json.UnmarshalContext(c.ctx, before, &current); err != nil {
				return nil, errors.New("active source download configuration unavailable")
			}
			old, oldErr := runtimeDownloadClientDigest(c.ctx, current, tag)
			next, nextErr := runtimeDownloadClientDigest(c.ctx, options, tag)
			if oldErr != nil || nextErr != nil || old != next {
				return restart("downloading a new source through a changed HTTP client requires an explicit restart")
			}
		}
		return view.httpClients.RuntimePreparedTransport(tag)
	}
	// Every fetch is synchronous through response-body close. The managed
	// transport separately retains uncertain body/native ownership on failure;
	// releasing this batch lease cannot certify those retained tails as closed.
	session.closeAndWait = func() error { once.Do(lease.Release); return nil }
	return session, nil
}

// runtimeDownloadClientDigest covers one HTTP client with its detour and resolver
// closure. Consumers that a download never enters do not count as its changes.
func runtimeDownloadClientDigest(ctx context.Context, options option.Options, tag string) (string, error) {
	routeOptions := common.PtrValueOrDefault(options.Route)
	if tag == "" {
		tag = routeOptions.DefaultHTTPClient
	}
	if tag == "" && len(options.HTTPClients) > 0 {
		tag = options.HTTPClients[0].Tag
	}
	routeOptions.DefaultHTTPClient = tag
	routeOptions.Rules, routeOptions.RuleSet = nil, nil
	options.Route = &routeOptions
	options.Inbounds, options.Services, options.CertificateProviders = nil, nil, nil
	// The graph requires the named clients of Realm outbounds to be defined.
	used := map[string]bool{tag: true}
	for _, outbound := range options.Outbounds {
		if hysteria, ok := outbound.Options.(*option.Hysteria2OutboundOptions); ok && hysteria.Realm != nil && hysteria.Realm.HTTPClient != nil {
			used[hysteria.Realm.HTTPClient.Tag] = true
		}
	}
	options.HTTPClients = common.Filter(options.HTTPClients, func(it option.HTTPClient) bool { return used[it.Tag] })
	cohorts, _, err := runtimeDependencyCohorts(ctx, options)
	if err != nil {
		return "", err
	}
	hashes := make([]string, len(cohorts))
	for index, cohort := range cohorts {
		hash := sha256.New()
		runtimegraph.HashField(hash, cohort.Fingerprint)
		for _, dependency := range cohort.Dependencies {
			runtimegraph.HashField(hash, hashes[dependency])
		}
		hashes[index] = hex.EncodeToString(hash.Sum(nil))
		if slices.Contains(cohort.Members, "http-manager") {
			return hashes[index], nil
		}
	}
	return "", errors.New("source HTTP client is absent")
}

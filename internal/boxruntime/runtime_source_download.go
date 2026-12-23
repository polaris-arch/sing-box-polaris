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

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/httpclient"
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
// sources are not fetched, so only a fetch needs its network path unchanged.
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
	// Publication replaces immutable source bytes and the canonical config.
	before := c.canonical
	previous := make(map[string]runtimeSourceSnapshot, len(c.currentSources))
	for _, source := range c.currentSources {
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
	session := &runtimeSourceDownloadSession{ctx: adapter.ContextWithRuntimeLease(c.ctx, lease), candidateDigest: runtimeDigest(candidate), dependencyDigest: runtimeDigest([]byte(fmt.Sprint("active-source-download:", view.identity))), previous: previous}
	var transports []*httpclient.ManagedTransport
	session.resolve = func(_ context.Context, source option.RuleSet) (http.RoundTripper, error) {
		client, err := runtimeSourceClient(options, source.RemoteOptions)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(before, candidate) {
			var current option.Options
			if err := json.UnmarshalContext(c.ctx, before, &current); err != nil {
				return nil, errors.New("active source download configuration unavailable")
			}
			old, oldErr := runtimeDownloadClientDigest(c.ctx, current, client)
			next, nextErr := runtimeDownloadClientDigest(c.ctx, options, client)
			if oldErr != nil || nextErr != nil || old != next {
				return nil, &runtimeEndpointRestartRequiredError{RuntimePlanError{Code: "RESTART_REQUIRED", Path: "route.rule_set", Message: "downloading a new source through a changed outbound or resolver requires an explicit restart"}}
			}
		}
		transport, err := view.httpClients.RuntimeSourceTransport(view, client)
		if err != nil {
			return nil, err
		}
		transports = append(transports, transport)
		return transport, nil
	}
	// Every fetch is synchronous through response-body close. The managed
	// transport separately retains uncertain body/native ownership on failure;
	// releasing this batch lease cannot certify those retained tails as closed.
	session.closeAndWait = func() error {
		var err error
		for _, transport := range transports {
			err = errors.Join(err, transport.RuntimeCloseAndWait())
		}
		lease.Release()
		return err
	}
	return session, nil
}

// runtimeSourceClient selects the same HTTP client as RemoteRuleSet.
func runtimeSourceClient(options option.Options, source option.RemoteRuleSet) (option.HTTPClientOptions, error) {
	client := common.PtrValueOrDefault(source.HTTPClient)
	if !client.IsEmpty() {
		if source.HasLegacyDownloadDetour() {
			return client, errors.New("http_client is conflict with deprecated download_detour field")
		}
		if client.Tag == "" {
			return client, nil
		}
	} else if source.HasLegacyDownloadDetour() {
		client.Detour = source.DownloadDetour //nolint:staticcheck
		client.DisableEmptyDirectCheck = true
		return client, nil
	}
	tag := client.Tag
	if tag == "" {
		tag = common.PtrValueOrDefault(options.Route).DefaultHTTPClient
	}
	if tag == "" && len(options.HTTPClients) == 0 {
		client.DefaultOutbound = true
		return client, nil
	}
	for _, definition := range options.HTTPClients {
		if tag == "" || definition.Tag == tag {
			return definition.Options(), nil
		}
	}
	return client, errors.New("http_client not found: " + tag)
}

// runtimeDownloadClientDigest covers everything that a download by client
// passes through: its detour, its resolver and the network defaults.
func runtimeDownloadClientDigest(ctx context.Context, options option.Options, client option.HTTPClientOptions) (string, error) {
	routeOptions := common.PtrValueOrDefault(options.Route)
	// The graph requires the named clients of Realm outbounds to be defined.
	realm := make(map[string]bool)
	for _, outbound := range options.Outbounds {
		if hysteria, ok := outbound.Options.(*option.Hysteria2OutboundOptions); ok && hysteria.Realm != nil && hysteria.Realm.HTTPClient != nil {
			realm[hysteria.Realm.HTTPClient.Tag] = true
		}
	}
	// The resolved download client is private, so it cannot shadow a Realm tag.
	client.Tag = ""
	options.HTTPClients = append(common.Filter(options.HTTPClients, func(it option.HTTPClient) bool { return realm[it.Tag] }), option.HTTPClient(client))
	routeOptions.DefaultHTTPClient = client.Tag
	routeOptions.Rules, routeOptions.RuleSet = nil, nil
	options.Route = &routeOptions
	options.Inbounds, options.Services, options.CertificateProviders = nil, nil, nil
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

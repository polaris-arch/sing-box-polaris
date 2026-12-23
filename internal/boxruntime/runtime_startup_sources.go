package boxruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

// A configured cache opens at Start. Defer its remote sources until then so
// an unused initial_path cannot prevent a valid cache entry from loading.
func runtimeStartupOptions(options option.Options, hasCache bool) (option.Options, bool) {
	incomplete := false
	if options.Route == nil {
		return options, false
	}
	routeOptions := *options.Route
	routeOptions.RuleSet = slices.Clone(routeOptions.RuleSet)
	for i, source := range routeOptions.RuleSet {
		if source.Type == C.RuleSetTypeRemote && (hasCache || source.RemoteOptions.InitialPath == "") {
			routeOptions.RuleSet[i] = option.RuleSet{Type: C.RuleSetTypeInline, Tag: source.Tag}
			incomplete = true
		}
	}
	options.Route = &routeOptions
	return options, incomplete
}

// dropInbounds keeps the inbounds of this graph from starting. They were built
// because outbounds depend on them, for example on the TUN redirect mark. The
// next graph creates its own.
func (g *preparedRuntimeGraph) dropInbounds() {
	g.inboundManager = nil
	isInbound := func(resource *runtimeResource) bool {
		for _, component := range resource.components {
			if component.inbound != nil {
				return true
			}
		}
		return false
	}
	for _, resource := range g.created {
		if isInbound(resource) {
			g.activate = append(g.activate, func() { resource.owner.Seal() })
		}
	}
	g.created = slices.DeleteFunc(g.created, isInbound)
	g.resources = slices.DeleteFunc(g.resources, isInbound)
}

// loadStartupRuleSets uses the open cache and the first graph to finish
// preparing remote rule sets before admitting traffic.
func (s *Box) loadStartupRuleSets() error {
	c := s.runtime
	c.access.Lock()
	expected, options, available := c.active, *c.startupOptions, c.currentSources
	c.access.Unlock()
	cached, err := s.cachedRuntimeSources(options)
	if err != nil {
		return err
	}
	var frozen option.Options
	var sources []runtimeSourceSnapshot
	for {
		session, problem := s.prepareRuntimeSourceDownload(expected, c.canonical, options)
		if problem != nil {
			return errors.New(problem.Message)
		}
		for _, source := range cached {
			session.previous[source.identity] = source
		}
		session.keepInitialPaths = true
		trusted, err := runtimePrepareRemoteSources(c.ctx, options, expected.EffectiveDigest, session)
		if err != nil {
			if len(cached) != 0 && errors.Is(err, errRuntimeRemoteSourceBytes) && !errors.Is(err, errRuntimeCleanupIncomplete) {
				s.logger.Warn("cached rule-sets exceed remote source budget, retrying with initial files or downloads")
				cached = nil
				continue
			}
			return E.Cause(err, "initial rule-set")
		}
		var problems []RuntimePlanError
		frozen, sources, _, problems = runtimeSnapshotSources(c.ctx, c.ctx, options, trusted, available...)
		if len(problems) == 0 {
			break
		}
		if len(cached) == 0 || problems[0].Code != "SOURCE_BUDGET_EXHAUSTED" {
			return E.New("initial rule-set: ", problems[0].Code, " ", problems[0].Path)
		}
		s.logger.Warn("cached rule-sets exceed source budget, retrying with initial files or downloads")
		cached = nil
	}
	rootDigest, err := c.runtimeCaptureRootDigest(c.ctx, expected)
	if err != nil {
		return err
	}
	c.access.Lock()
	c.sequence++
	transaction := fmt.Sprintf("transaction:%s:%d", expected.Incarnation, c.sequence)
	c.plans[transaction] = &runtimePlanRecord{
		plan:       RuntimeConfigPlan{TransactionID: transaction, Expected: expected, CandidateDigest: expected.EffectiveDigest, ClientImpactPolicyVersion: RuntimeClientImpactPolicyExplicit, ExpiresAtUnixMilli: c.now().Add(runtimePlanLifetime).UnixMilli()},
		options:    frozen,
		sources:    sources,
		rootDigest: rootDigest,
		canonical:  c.canonical,
	}
	c.access.Unlock()
	operation, err := s.applyRuntimeConfig(c.ctx, "", RuntimeConfigApply{ContractVersion: RuntimeConfigContractVersion, TransactionID: transaction, Expected: expected, CandidateDigest: expected.EffectiveDigest})
	if err != nil {
		return err
	}
	if operation.Active == expected {
		problem := operation.Errors[len(operation.Errors)-1]
		return E.New("startup configuration was not published: ", problem.Code, " ", problem.Path, " ", problem.Message)
	}
	return nil
}

func (s *Box) cachedRuntimeSources(options option.Options) ([]runtimeSourceSnapshot, error) {
	cacheFile := service.FromContext[adapter.CacheFile](s.runtime.ctx)
	if cacheFile == nil {
		return nil, nil
	}
	var result []runtimeSourceSnapshot
	for _, source := range options.Route.RuleSet {
		if source.Type != C.RuleSetTypeRemote {
			continue
		}
		for _, tag := range source.Tag {
			saved := cacheFile.LoadRuleSet(tag, runtimeSourceInputLimit(source.ResourceLimits))
			if saved == nil {
				continue
			}
			address := strings.ReplaceAll(source.RemoteOptions.URL, C.RuleSetTagPlaceholder, tag)
			hash := sha256.Sum256([]byte(address))
			// Only positive URL evidence can displace a configured initial file.
			if len(saved.URLHash) == 0 && source.RemoteOptions.InitialPath != "" {
				continue
			}
			if len(saved.URLHash) > 0 && !bytes.Equal(saved.URLHash, hash[:]) {
				s.logger.Info("ignore cached rule-set downloaded from another URL")
				continue
			}
			identity, err := runtimeSourceIdentity(source, tag)
			if err != nil {
				return nil, err
			}
			result = append(result, runtimeSourceSnapshot{identity: identity, digest: runtimeDigest(saved.Content), content: saved.Content, remoteURL: address, downloadDependencyDigest: runtimeSourceCacheFile, updateInterval: runtimeSourceUpdateInterval(source.RemoteOptions), updated: saved.LastUpdated})
		}
	}
	return result, nil
}

// Decode and check matcher construction while this source can still fall
// back. Carry the frozen rule forward so startup does not decode it again.
func runtimeFreezeStartupSource(ctx context.Context, source option.RuleSet, tag string, content []byte) (option.RuleSet, bool) {
	inline, code := runtimeFreezeSource(ctx, source, tag, content)
	if code != "" {
		return option.RuleSet{}, false
	}
	for _, rule := range inline.InlineOptions.Rules {
		if ctx.Err() != nil {
			return option.RuleSet{}, false
		}
		if _, err := R.NewHeadlessRule(ctx, rule); err != nil {
			return option.RuleSet{}, false
		}
	}
	return inline, true
}

func (source *runtimeSourceSnapshot) reusedDownload(previous []runtimeSourceSnapshot) bool {
	return slices.ContainsFunc(previous, func(it runtimeSourceSnapshot) bool {
		return it.identity == source.identity && it.updated.Equal(source.updated)
	})
}

func (s *Box) cacheRuntimeSources(previous, sources []runtimeSourceSnapshot) {
	c := s.runtime
	cacheFile := service.FromContext[adapter.CacheFile](c.ctx)
	if cacheFile == nil || len(sources) == 0 {
		return
	}
	// A same-byte refresh can finish saving after another Apply switches a
	// tag to a new URL. Order the writes and skip superseded downloads.
	// No disk work runs under the coordinator lock.
	c.sourceCacheWrites.Lock()
	defer c.sourceCacheWrites.Unlock()
	c.access.Lock()
	current := c.currentSources
	c.access.Unlock()
	for _, source := range sources {
		if source.remoteURL == "" || source.downloadDependencyDigest == runtimeSourceCacheFile ||
			strings.HasPrefix(source.downloadDependencyDigest, runtimeSourceInitialFile) ||
			source.reusedDownload(previous) || !source.reusedDownload(current) {
			continue
		}
		hash := sha256.Sum256([]byte(source.remoteURL))
		if err := cacheFile.SaveRuleSet(source.tag, &adapter.SavedBinary{LastUpdated: source.updated, Content: source.content, URLHash: hash[:]}); err != nil {
			s.logger.Error("save rule-set cache: ", err)
		}
	}
}

func runtimeSourceUpdateInterval(options option.RemoteRuleSet) time.Duration {
	if options.UpdateInterval <= 0 {
		return 24 * time.Hour
	}
	return time.Duration(options.UpdateInterval)
}

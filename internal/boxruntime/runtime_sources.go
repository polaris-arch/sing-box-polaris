package boxruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/internal/runtimegraph"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/task"
	"github.com/sagernet/sing/service/filemanager"
)

const runtimeSourceByteLimit = 16 << 20
const runtimeSourceCacheFile = "cache-file"
const runtimeSourceInitialFile = "initial-file:"

var errRuntimeInitialSourcePreparation = errors.New("initial runtime source preparation failed")
var errRuntimeRemoteSourceBytes = errors.New("remote source bytes exceed budget")

type runtimeSourceSnapshot struct {
	identity                 string
	tag                      string
	path                     string
	digest                   string
	content                  []byte
	remoteURL                string
	candidateDigest          string
	downloadDependencyDigest string
	updateInterval           time.Duration
	updated                  time.Time
	ruleSet                  option.RuleSet
}

// A tag is an independent materialized source. Its siblings still belong
// to the full candidate digest, not to its download or refresh identity.
func runtimeSourceIdentity(source option.RuleSet, tag string) (string, error) {
	source.Tag = []string{tag}
	encoded, err := json.Marshal(source)
	if err != nil {
		return "", err
	}
	return runtimeDigest(encoded) + ":" + tag, nil
}

func runtimeSourceInputLimit(limits *option.RuleSetResourceLimits) int64 {
	if limits != nil && limits.InputBytes > 0 {
		return min(runtimeSourceByteLimit, limits.InputBytes)
	}
	return runtimeSourceByteLimit
}

func runtimeReadSource(ctx context.Context, path string, inputLimit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	content, err := srs.ReadFile(ctx, path, inputLimit)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return content, nil
}

func runtimeSnapshotSources(request context.Context, registry context.Context, options option.Options, trusted map[string]runtimeSourceSnapshot, current ...runtimeSourceSnapshot) (option.Options, []runtimeSourceSnapshot, string, []RuntimePlanError) {
	// Freeze selector ownership before remote download consumers become inline.
	options = withAppProbeSelectionScope(options)
	if options.Route == nil {
		return options, nil, runtimeDigest(nil), nil
	}
	var candidateDigest string
	if len(trusted) != 0 {
		// Only prepared remote snapshots need proof of the full candidate.
		encodedCandidate, candidateErr := json.MarshalContext(registry, options)
		if candidateErr != nil {
			return options, nil, "", []RuntimePlanError{{Code: "INVALID_SOURCE_PROVENANCE", Path: "route.rule_set"}}
		}
		candidateDigest = runtimeDigest(encodedCandidate)
	}
	routeOptions := *options.Route
	options.Route = &routeOptions
	var frozen []option.RuleSet
	var snapshots []runtimeSourceSnapshot
	totalBytes := 0
	hash := sha256.New()
	for i, source := range routeOptions.RuleSet {
		if err := request.Err(); err != nil {
			return options, nil, "", []RuntimePlanError{{Code: "CANCELED", Path: "route.rule_set"}}
		}
		inputLimit := runtimeSourceInputLimit(source.ResourceLimits)
		for _, tag := range source.Tag {
			identity, err := runtimeSourceIdentity(source, tag)
			if err != nil {
				return options, nil, "", []RuntimePlanError{{Code: "INVALID_SOURCE", Path: "route.rule_set"}}
			}
			path := ""
			var content []byte
			var prepared runtimeSourceSnapshot
			switch source.Type {
			case "", C.RuleSetTypeInline:
				inline := source
				inline.Tag = []string{tag}
				frozen = append(frozen, inline)
				runtimegraph.HashField(hash, identity)
				continue
			case C.RuleSetTypeLocal:
				path = filemanager.BasePath(registry, strings.ReplaceAll(source.LocalOptions.Path, C.RuleSetTagPlaceholder, tag))
				path, err = filepath.Abs(path)
				if err != nil {
					break
				}
				// The read retains registry filesystem bindings and request cancellation
				// is checked before/after; no successful resource lifetime uses request.
				content, err = runtimeReadSource(registry, path, inputLimit)
			case C.RuleSetTypeRemote:
				if snapshot, ok := trusted[identity]; ok {
					if snapshot.identity != identity || snapshot.digest != runtimeDigest(snapshot.content) || snapshot.remoteURL != strings.ReplaceAll(source.RemoteOptions.URL, C.RuleSetTagPlaceholder, tag) || snapshot.candidateDigest != candidateDigest || snapshot.downloadDependencyDigest == "" {
						return options, nil, "", []RuntimePlanError{{Code: "INVALID_SOURCE_PROVENANCE", Path: fmt.Sprintf("route.rule_set[%d]", i)}}
					}
					content = snapshot.content
					prepared = snapshot
				} else {
					return options, nil, "", []RuntimePlanError{{Code: "SOURCE_PREPARATION_REQUIRED", Path: fmt.Sprintf("route.rule_set[%d]", i), Message: "verified immutable remote bytes are not available"}}
				}
			default:
				err = fmt.Errorf("unsupported source format")
			}
			if err != nil {
				code := "SOURCE_READ_FAILED"
				if inputLimit < runtimeSourceByteLimit && errors.Is(err, srs.ErrResourceLimit) {
					code = "INVALID_SOURCE"
				}
				return options, nil, "", []RuntimePlanError{{Code: code, Path: fmt.Sprintf("route.rule_set[%d]", i)}}
			}
			if request.Err() != nil {
				return options, nil, "", []RuntimePlanError{{Code: "CANCELED", Path: "route.rule_set"}}
			}
			totalBytes += len(content)
			if len(content) > runtimeSourceByteLimit || totalBytes > 64<<20 || len(snapshots) >= 256 {
				return options, nil, "", []RuntimePlanError{{Code: "SOURCE_BUDGET_EXHAUSTED", Path: "route.rule_set"}}
			}
			digest := runtimeDigest(content)
			// Unchanged local bytes keep the decode the current graph already owns.
			if reused := slices.IndexFunc(current, func(previous runtimeSourceSnapshot) bool {
				return previous.tag == tag && previous.identity == identity && previous.path == path && previous.digest == digest && previous.ruleSet.Type == C.RuleSetTypeInline
			}); source.Type == C.RuleSetTypeLocal && reused >= 0 {
				frozen = append(frozen, current[reused].ruleSet)
				snapshots = append(snapshots, current[reused])
				runtimegraph.HashField(hash, identity)
				runtimegraph.HashField(hash, digest)
				continue
			}
			inline := prepared.ruleSet
			if inline.Type != C.RuleSetTypeInline {
				var code string
				inline, code = runtimeFreezeSource(request, source, tag, content)
				if code == "CANCELED" {
					return options, nil, "", []RuntimePlanError{{Code: code, Path: "route.rule_set"}}
				}
				if code != "" {
					return options, nil, "", []RuntimePlanError{{Code: code, Path: fmt.Sprintf("route.rule_set[%d]", i)}}
				}
			}
			frozen = append(frozen, inline)
			snapshot := runtimeSourceSnapshot{identity: identity, tag: tag, path: path, digest: digest, content: append([]byte(nil), content...)}
			switch source.Type {
			case C.RuleSetTypeLocal:
				snapshot.ruleSet = inline
			case C.RuleSetTypeRemote:
				snapshot.path = prepared.path
				snapshot.remoteURL = prepared.remoteURL
				snapshot.candidateDigest = prepared.candidateDigest
				snapshot.downloadDependencyDigest = prepared.downloadDependencyDigest
				snapshot.updateInterval = prepared.updateInterval
				snapshot.updated = prepared.updated
				runtimegraph.HashField(hash, snapshot.remoteURL)
				runtimegraph.HashField(hash, snapshot.downloadDependencyDigest)
			}
			snapshots = append(snapshots, snapshot)
			runtimegraph.HashField(hash, identity)
			runtimegraph.HashField(hash, digest)
		}
	}
	options.Route.RuleSet = frozen
	return options, snapshots, hex.EncodeToString(hash.Sum(nil)), nil
}

func runtimeFreezeSource(ctx context.Context, source option.RuleSet, tag string, content []byte) (option.RuleSet, string) {
	var compatible option.PlainRuleSetCompat
	var limits srs.ReadLimits
	var err error
	if source.ResourceLimits != nil {
		limits = *source.ResourceLimits
	}
	switch source.Format {
	case C.RuleSetFormatSource, "":
		compatible, err = srs.ReadSourceContextWithLimits(ctx, content, limits)
	case C.RuleSetFormatBinary:
		limits, err = srs.ResolveReadLimits(limits)
		if err != nil {
			break
		}
		// The decoder leaves container trailers unread. Budget the entire artifact.
		if int64(len(content)) > limits.InputBytes {
			err = srs.ErrResourceLimit
			break
		}
		compatible, err = srs.ReadContextWithLimits(ctx, bytes.NewReader(content), false, limits)
	default:
		err = fmt.Errorf("unsupported source format")
	}
	if ctx.Err() != nil {
		return option.RuleSet{}, "CANCELED"
	}
	if err != nil {
		return option.RuleSet{}, "INVALID_SOURCE"
	}
	plain, err := compatible.Upgrade()
	if err != nil {
		return option.RuleSet{}, "INVALID_SOURCE_VERSION"
	}
	inline := source
	inline.Type = C.RuleSetTypeInline
	inline.Tag = []string{tag}
	inline.Format = ""
	inline.InlineOptions = plain
	inline.LocalOptions = option.LocalRuleSet{}
	inline.RemoteOptions = option.RemoteRuleSet{}
	return inline, ""
}

func runtimeCheckSources(ctx context.Context, snapshots []runtimeSourceSnapshot) error {
	for _, snapshot := range snapshots {
		if snapshot.path == "" {
			continue
		}
		// A larger file cannot match the frozen snapshot.
		content, err := runtimeReadSource(ctx, snapshot.path, int64(max(1, len(snapshot.content))))
		if err != nil && !errors.Is(err, srs.ErrResourceLimit) {
			return fmt.Errorf("source unavailable before commit")
		}
		if err != nil || runtimeDigest(content) != snapshot.digest {
			return fmt.Errorf("source revision changed before commit")
		}
	}
	return nil
}

// runtimeSourceDownloadSession is supplied by Box. resolve proves that the
// candidate leaves the download closure of one source unchanged and uses the
// captured HTTP/detour/DNS closure. closeAndWait releases per-fetch
// reservations and the retained graph lease after actual fetch/body completion;
// it must not stop the borrowed manager or its shared native workers.
// A live mutable manager or process-default client is not a valid session.
// The session owns ctx's resource capabilities until closeAndWait returns.
type runtimeSourceRefreshKey struct{}

type runtimeSourceDownloadSession struct {
	ctx              context.Context
	candidateDigest  string
	dependencyDigest string
	resolve          func(context.Context, option.RuleSet) (http.RoundTripper, error)
	closeAndWait     func() error
	previous         map[string]runtimeSourceSnapshot
	keepInitialPaths bool // cold startup still checks and watches selected initial files
}

type runtimeRemoteSourceInputLimitError int

func (runtimeRemoteSourceInputLimitError) Error() string {
	return "configured remote source input limit exceeded"
}

func (runtimeRemoteSourceInputLimitError) Unwrap() error { return srs.ErrResourceLimit }

// runtimePrepareRemoteSources keeps source authority transaction-owned. The
// returned private batch is consumed once by the same Plan, whose dependency
// digest binds exact bytes and current-revision downloader provenance.
func runtimePrepareRemoteSources(request context.Context, options option.Options, candidateDigest string, session *runtimeSourceDownloadSession) (result map[string]runtimeSourceSnapshot, resultErr error) {
	if session == nil {
		return nil, errors.New("candidate source download session missing")
	}
	if session.closeAndWait == nil {
		return nil, errors.New("candidate source download join missing")
	}
	defer func() {
		cleanup := session.closeAndWait()
		if cleanup != nil {
			result = nil
			resultErr = errors.Join(resultErr, runtimeCleanupResult(cleanup))
		}
	}()
	if session.ctx == nil || session.resolve == nil || session.dependencyDigest == "" || candidateDigest == "" || session.candidateDigest != candidateDigest {
		return nil, errors.New("candidate source download provenance mismatch")
	}
	ctx, cancel := context.WithCancel(session.ctx)
	defer cancel()
	stopped := make(chan struct{})
	stop := context.AfterFunc(request, func() { defer close(stopped); cancel() })
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
	if err := request.Err(); err != nil {
		return nil, err
	}
	result = make(map[string]runtimeSourceSnapshot)
	if options.Route == nil {
		return result, nil
	}
	total := 0
	var access sync.Mutex
	var downloads task.Group
	downloading := false
	due, _ := request.Value(runtimeSourceRefreshKey{}).(map[string]bool)
	for i, source := range options.Route.RuleSet {
		if source.Type != C.RuleSetTypeRemote {
			continue
		}
		inputLimit := runtimeSourceInputLimit(source.ResourceLimits)
		for _, tag := range source.Tag {
			if len(result) >= 256 {
				return nil, errors.New("remote source count exceeds budget")
			}
			identity, err := runtimeSourceIdentity(source, tag)
			if err != nil {
				return nil, errors.New("remote source identity is invalid")
			}
			if _, duplicate := result[identity]; duplicate {
				return nil, errors.New("duplicate remote source identity")
			}
			old, ok := session.previous[identity]
			if session.keepInitialPaths {
				if ok && old.downloadDependencyDigest == runtimeSourceCacheFile {
					old.ruleSet, ok = runtimeFreezeStartupSource(ctx, source, tag, old.content)
				}
				if !ok && source.RemoteOptions.InitialPath != "" {
					old, err = runtimeReadInitialRemote(ctx, source, tag, identity, inputLimit)
					if err == nil {
						old.ruleSet, ok = runtimeFreezeStartupSource(ctx, source, tag, old.content)
					}
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if ok && !due[identity] {
				if !session.keepInitialPaths {
					old.path = ""
				}
				old.candidateDigest = candidateDigest
				result[identity] = old
				total += len(old.content)
				if total > 64<<20 {
					return nil, errRuntimeRemoteSourceBytes
				}
				continue
			}
			address := strings.ReplaceAll(source.RemoteOptions.URL, C.RuleSetTagPlaceholder, tag)
			parsed, err := url.Parse(address)
			if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
				return nil, errors.New("remote source URL must use HTTP or HTTPS")
			}
			transport, err := session.resolve(ctx, source)
			if err != nil {
				return nil, err
			}
			if transport == nil {
				return nil, errors.New("candidate source transport missing")
			}
			result[identity] = runtimeSourceSnapshot{}
			downloading = true
			downloads.Append0(func(ctx context.Context) error {
				// Timeout requests cancellation; synchronous return/body close and the
				// session join, not the timeout, establish actual worker completion.
				fetchContext, fetchCancel := context.WithTimeout(ctx, C.RuleSetDownloadTimeout)
				defer fetchCancel()
				content, err := runtimeDownloadSource(fetchContext, address, transport, inputLimit)
				if err != nil {
					if inputLimit < runtimeSourceByteLimit && errors.Is(err, srs.ErrResourceLimit) && !errors.Is(err, errRuntimeCleanupIncomplete) {
						return runtimeRemoteSourceInputLimitError(i)
					}
					return E.Cause(err, "rule-set[", tag, "]")
				}
				access.Lock()
				defer access.Unlock()
				total += len(content)
				if total > 64<<20 {
					return errRuntimeRemoteSourceBytes
				}
				result[identity] = runtimeSourceSnapshot{identity: identity, digest: runtimeDigest(content), content: content, remoteURL: address, candidateDigest: candidateDigest, downloadDependencyDigest: session.dependencyDigest, updateInterval: runtimeSourceUpdateInterval(source.RemoteOptions), updated: time.Now()}
				return nil
			})
		}
	}
	// As in route.Router.
	if C.IsIos {
		downloads.Concurrency(1)
	} else {
		downloads.Concurrency(5)
	}
	downloads.FastFail()
	if downloading {
		if err := downloads.Run(ctx); err != nil {
			return nil, err
		}
	}
	if err := request.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func runtimeDownloadSource(ctx context.Context, address string, transport http.RoundTripper, inputLimit int64) (content []byte, resultErr error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("remote source request is invalid")
	}
	client := &http.Client{Transport: transport}
	response, err := client.Do(request)
	if err != nil {
		var cleanup error
		if response != nil && response.Body != nil {
			cleanup = runtimeCleanupResult(response.Body.Close())
		}
		// The URL can contain a token.
		if urlError, ok := errors.AsType[*url.Error](err); ok {
			err = urlError.Err
		}
		return nil, errors.Join(E.Cause(err, "remote source request failed"), cleanup)
	}
	if response == nil || response.Body == nil {
		return nil, errors.New("remote source response missing")
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			content = nil
			resultErr = errors.Join(resultErr, runtimeCleanupResult(err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("remote source returned HTTP status %d", response.StatusCode)
	}
	if response.ContentLength > inputLimit {
		return nil, srs.ErrResourceLimit
	}
	content, err = srs.ReadContent(response.Body, inputLimit)
	if err != nil {
		if errors.Is(err, srs.ErrResourceLimit) {
			return nil, err
		}
		return nil, errors.New("remote source body read failed")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	return content, nil
}

func runtimeEqualSourceSnapshots(first, second []runtimeSourceSnapshot) bool {
	if len(first) != len(second) {
		return false
	}
	for index, a := range first {
		b := second[index]
		// A remote initial_path proves the startup read. Once admitted, the
		// scheduled download owns the bytes and no longer depends on that file.
		if a.identity != b.identity || a.remoteURL != b.remoteURL || (a.remoteURL == "" && a.path != b.path) ||
			a.digest != b.digest || !bytes.Equal(a.content, b.content) {
			return false
		}
	}
	return true
}

// Startup has no current graph to borrow. A configured InitialPath seeds
// immutable bytes; loadStartupRuleSets loads the other rule sets later.
// The path is retained so Apply's ordinary source recheck detects replacement.
func runtimeInitialRemoteSources(ctx context.Context, options option.Options, candidateDigest string) (map[string]runtimeSourceSnapshot, error) {
	result := make(map[string]runtimeSourceSnapshot)
	if options.Route == nil {
		return result, nil
	}
	total := 0
	for _, source := range options.Route.RuleSet {
		if source.Type != C.RuleSetTypeRemote {
			continue
		}
		inputLimit := runtimeSourceInputLimit(source.ResourceLimits)
		for _, tag := range source.Tag {
			if len(result) >= 256 {
				return nil, errors.New("remote source count exceeds budget")
			}
			identity, err := runtimeSourceIdentity(source, tag)
			if err != nil {
				return nil, errors.New("remote source identity is invalid")
			}
			if _, duplicate := result[identity]; duplicate {
				return nil, errors.New("duplicate remote source identity")
			}
			initial, err := runtimeReadInitialRemote(ctx, source, tag, identity, inputLimit)
			if err != nil {
				return nil, err
			}
			total += len(initial.content)
			if total > 64<<20 {
				return nil, errRuntimeRemoteSourceBytes
			}
			initial.candidateDigest = candidateDigest
			result[identity] = initial
		}
	}
	return result, nil
}

func runtimeReadInitialRemote(ctx context.Context, source option.RuleSet, tag, identity string, inputLimit int64) (runtimeSourceSnapshot, error) {
	path := filemanager.BasePath(ctx, strings.ReplaceAll(source.RemoteOptions.InitialPath, C.RuleSetTagPlaceholder, tag))
	path, err := filepath.Abs(path)
	if err != nil {
		return runtimeSourceSnapshot{}, errors.New("remote initial path is invalid")
	}
	content, err := runtimeReadSource(ctx, path, inputLimit)
	if err != nil {
		if inputLimit < runtimeSourceByteLimit && errors.Is(err, srs.ErrResourceLimit) {
			return runtimeSourceSnapshot{}, errRuntimeInitialSourcePreparation
		}
		return runtimeSourceSnapshot{}, errors.New("remote initial source is unavailable")
	}
	return runtimeSourceSnapshot{identity: identity, path: path, digest: runtimeDigest(content), content: content, remoteURL: strings.ReplaceAll(source.RemoteOptions.URL, C.RuleSetTagPlaceholder, tag), downloadDependencyDigest: runtimeSourceInitialFile + runtimeDigest([]byte(path)), updateInterval: runtimeSourceUpdateInterval(source.RemoteOptions), updated: time.Now()}, nil
}

package boxruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/mixed"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type runtimeSourceTestTransport func(*http.Request) (*http.Response, error)

func (f runtimeSourceTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type runtimeSourceTestBody struct {
	io.Reader
	closed   *atomic.Bool
	closeErr error
}

func (b *runtimeSourceTestBody) Close() error { b.closed.Store(true); return b.closeErr }
func runtimeRemoteTestOptions() option.Options {
	return option.Options{Route: &option.RouteOptions{RuleSet: []option.RuleSet{{Type: C.RuleSetTypeRemote, Tag: []string{"sites"}, Format: C.RuleSetFormatSource, RemoteOptions: option.RemoteRuleSet{URL: "https://rules.example/sites.json"}}}}}
}

func runtimeRemoteTestDigest(t *testing.T, options option.Options) string {
	t.Helper()
	encoded, err := json.MarshalContext(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	return runtimeDigest(encoded)
}

func runtimeRemoteTestSession(digest string, transport http.RoundTripper, close func() error) *runtimeSourceDownloadSession {
	return &runtimeSourceDownloadSession{ctx: context.Background(), candidateDigest: digest, dependencyDigest: "http-owner:original", resolve: func(context.Context, option.RuleSet) (http.RoundTripper, error) { return transport, nil }, closeAndWait: close}
}

func TestRuntimeRemoteSourceClosesBodyBeforeReleasingOriginalOwner(t *testing.T) {
	for _, test := range []struct {
		name     string
		original []byte
		empty    bool
	}{
		{"nonempty", runtimeTestSourceBytes("first.example"), false},
		{"empty", []byte(`{"version":3,"rules":[]}`), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := runtimeRemoteTestOptions()
			digest := runtimeRemoteTestDigest(t, options)
			var closed atomic.Bool
			original := test.original
			transport := runtimeSourceTestTransport(func(request *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: &runtimeSourceTestBody{Reader: bytes.NewReader(original), closed: &closed}}, nil
			})
			joined := false
			session := runtimeRemoteTestSession(digest, transport, func() error {
				if !closed.Load() {
					t.Error("owner released before original response body close")
				}
				joined = true
				return nil
			})
			batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, session)
			if err != nil {
				t.Fatal(err)
			}
			if !joined {
				t.Fatal("original owner not joined")
			}
			frozen, snapshots, _, failures := runtimeSnapshotSources(context.Background(), context.Background(), options, batch)
			if len(failures) != 0 {
				t.Fatal(failures)
			}
			if frozen.Route.RuleSet[0].Type != C.RuleSetTypeInline || len(snapshots) != 1 {
				t.Fatal("remote source not frozen")
			}
			if snapshots[0].digest != runtimeDigest(original) || !bytes.Equal(snapshots[0].content, original) {
				t.Fatal("frozen digest/bytes changed after original owner close")
			}
			set, err := R.NewRuleSet(context.Background(), logger.NOP(), "sites", frozen.Route.RuleSet[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := set.Close(); err != nil {
					t.Error(err)
				}
			})
			if set.Match(&adapter.InboundContext{Domain: "first.example"}) == test.empty {
				t.Fatal("empty/nonempty frozen source has wrong matching semantics")
			}
			if test.empty && set.Metadata() != (adapter.RuleSetMetadata{}) {
				t.Fatal("empty frozen source retained nonempty metadata")
			}
			for key, value := range batch {
				value.content[0] = '!'
				batch[key] = value
			}
			if snapshots[0].content[0] != '{' {
				t.Fatal("immutable plan bytes alias download batch")
			}
		})
	}
}

func TestRuntimeRemoteSourceBodyCloseFailureRejectsBatch(t *testing.T) {
	options := runtimeRemoteTestOptions()
	digest := runtimeRemoteTestDigest(t, options)
	var closed atomic.Bool
	transport := runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: &runtimeSourceTestBody{Reader: bytes.NewReader(runtimeTestSourceBytes("first.example")), closed: &closed, closeErr: errors.New("uncertain close")}}, nil
	})
	batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, runtimeRemoteTestSession(digest, transport, func() error { return nil }))
	if err == nil || batch != nil || !closed.Load() {
		t.Fatal("uncertain body completion accepted")
	}
}

func TestRuntimeRemoteSourceDownloadFailureDoesNotMutatePrevious(t *testing.T) {
	options := runtimeRemoteTestOptions()
	digest := runtimeRemoteTestDigest(t, options)
	previous := map[string]runtimeSourceSnapshot{"old": {content: []byte("unchanged"), digest: "original"}}
	session := runtimeRemoteTestSession(digest, runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("network failed") }), func() error { return nil })
	session.previous = previous
	batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, session)
	if err == nil || batch != nil || string(previous["old"].content) != "unchanged" {
		t.Fatal("failed fetch changed previous graph source")
	}
}

func TestRuntimeRemoteSourceProvenanceRejectsDifferentCandidate(t *testing.T) {
	options := runtimeRemoteTestOptions()
	digest := runtimeRemoteTestDigest(t, options)
	var closed atomic.Bool
	transport := runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: &runtimeSourceTestBody{Reader: bytes.NewReader(runtimeTestSourceBytes("first.example")), closed: &closed}}, nil
	})
	batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, runtimeRemoteTestSession(digest, transport, func() error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	options.Route.RuleSet[0].RemoteOptions.URL = "https://rules.example/replacement.json"
	_, _, _, failures := runtimeSnapshotSources(context.Background(), context.Background(), options, batch)
	if len(failures) == 0 {
		t.Fatal("different source options accepted old bytes")
	}
}

func TestRuntimeRemoteSourceScheduledReuseDoesNotRedownloadNonDueSource(t *testing.T) {
	options := runtimeRemoteTestOptions()
	digest := runtimeRemoteTestDigest(t, options)
	var closed atomic.Bool
	var requests atomic.Int32
	transport := runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return &http.Response{StatusCode: 200, Body: &runtimeSourceTestBody{Reader: bytes.NewReader(runtimeTestSourceBytes("first.example")), closed: &closed}}, nil
	})
	batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, runtimeRemoteTestSession(digest, transport, func() error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	session := runtimeRemoteTestSession(digest, transport, func() error { return nil })
	session.previous = batch
	ctx := context.WithValue(context.Background(), runtimeSourceRefreshKey{}, map[string]bool{})
	reused, err := runtimePrepareRemoteSources(ctx, options, digest, session)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || len(reused) != 1 {
		t.Fatal("non-due source redownloaded")
	}
	src := &options.Route.RuleSet[0]
	src.RemoteOptions.InitialPath = filepath.Join(t.TempDir(), "seed.json")
	r3SourceWrite(t, src.RemoteOptions.InitialPath, runtimeTestSourceBytes("seed.example"))
	digest = runtimeRemoteTestDigest(t, options)
	session = runtimeRemoteTestSession(digest, transport, func() error { return nil })
	session.previous, err = runtimeInitialRemoteSources(t.Context(), options, digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runtimePrepareRemoteSources(ctx, options, digest, session); err != nil || requests.Load() != 1 {
		t.Fatal("an unrelated refresh tried to download a non-due seeded source", requests.Load(), err)
	}
}

func TestRuntimeRemoteSourceLimitClosesOriginalBody(t *testing.T) {
	const content = `{"version":3,"rules":[]}`
	for _, test := range []struct {
		name          string
		inputLimit    int64
		contentLength int64
		wantRead      int
		wantError     bool
	}{
		{"managed maximum", 0, runtimeSourceByteLimit + 1, 0, true},
		{"configured above managed maximum", runtimeSourceByteLimit + 2, runtimeSourceByteLimit + 1, 0, true},
		{"configured maximum with length", 4, int64(len(content)), 0, true},
		{"configured maximum without length", 4, -1, 5, true},
		{"exact length", int64(len(content)), -1, len(content), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := runtimeRemoteTestOptions()
			if test.inputLimit > 0 {
				options.Route.RuleSet[0].ResourceLimits = &option.RuleSetResourceLimits{InputBytes: test.inputLimit}
			}
			digest := runtimeRemoteTestDigest(t, options)
			var closed atomic.Bool
			body := strings.NewReader(content)
			transport := runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: &runtimeSourceTestBody{Reader: body, closed: &closed}, ContentLength: test.contentLength}, nil
			})
			session := runtimeRemoteTestSession(digest, transport, func() error { return nil })
			batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, session)
			if test.wantError {
				if batch != nil || !errors.Is(err, srs.ErrResourceLimit) {
					t.Fatalf("oversize response did not fail the batch: %v", err)
				}
			} else if len(batch) != 1 || err != nil {
				t.Fatalf("exact limit did not admit the response: %v", err)
			}
			var configured runtimeRemoteSourceInputLimitError
			wantConfigured := test.wantError && test.inputLimit > 0 && test.inputLimit < runtimeSourceByteLimit
			if errors.As(err, &configured) != wantConfigured || (wantConfigured && configured != 0) {
				t.Fatalf("wrong source limit classification: %v", err)
			}
			if read := len(content) - body.Len(); read != test.wantRead {
				t.Fatalf("read %d bytes, want %d", read, test.wantRead)
			}
			if !closed.Load() {
				t.Fatal("original response body leaked")
			}
		})
	}
}

func TestRuntimeRemoteSourceSnapshotEqualityTracksContentAndSourceIdentity(t *testing.T) {
	first := []runtimeSourceSnapshot{{identity: "source", digest: "bytes-a", remoteURL: "https://rules.example/a", downloadDependencyDigest: "egress-a", updateInterval: time.Hour}}
	same := append([]runtimeSourceSnapshot(nil), first...)
	if !runtimeEqualSourceSnapshots(first, same) {
		t.Fatal("unchanged source is not a no-op")
	}
	same[0].digest = "bytes-b"
	if runtimeEqualSourceSnapshots(first, same) {
		t.Fatal("changed bytes ignored")
	}
	same[0] = first[0]
	same[0].downloadDependencyDigest = "egress-b"
	if !runtimeEqualSourceSnapshots(first, same) {
		t.Fatal("unchanged bytes caused provenance-only publication")
	}
	same[0].identity = "different-source-options"
	if runtimeEqualSourceSnapshots(first, same) {
		t.Fatal("source selection change ignored")
	}
}

type runtimeSourceReadFailure struct{}

func (runtimeSourceReadFailure) Read([]byte) (int, error) { return 0, errors.New("body failure") }
func TestRuntimeRemoteSourceReadFailureStillClosesBody(t *testing.T) {
	var closed atomic.Bool
	transport := runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: &runtimeSourceTestBody{Reader: runtimeSourceReadFailure{}, closed: &closed}}, nil
	})
	content, err := runtimeDownloadSource(context.Background(), "https://rules.example/sites.json", transport, runtimeSourceByteLimit)
	if err == nil || content != nil || !closed.Load() {
		t.Fatal("failed read lost original body ownership")
	}
}

func TestRuntimeRemoteSourceCancellationWaitsActualRoundTrip(t *testing.T) {
	options := runtimeRemoteTestOptions()
	digest := runtimeRemoteTestDigest(t, options)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var joined atomic.Bool
	transport := runtimeSourceTestTransport(func(request *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return nil, request.Context().Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := runtimeRemoteTestSession(digest, transport, func() error { joined.Store(true); return nil })
	go func() { defer close(done); _, _ = runtimePrepareRemoteSources(ctx, options, digest, session) }()
	<-entered
	cancel()
	select {
	case <-done:
		t.Fatal("observer cancellation fabricated original completion")
	default:
	}
	if joined.Load() {
		t.Fatal("lease released while RoundTrip still executing")
	}
	close(release)
	<-done
	if !joined.Load() {
		t.Fatal("actual completion not joined")
	}
}

func TestRuntimeRemoteSourceUsesEachSelectedTransport(t *testing.T) {
	options := runtimeRemoteTestOptions()
	first := options.Route.RuleSet[0]
	first.RemoteOptions.HTTPClient = &option.HTTPClientOptions{Tag: "a"}
	second := first
	second.Tag = []string{"other"}
	second.RemoteOptions.URL = "https://rules.example/other.json"
	second.RemoteOptions.HTTPClient = &option.HTTPClientOptions{Tag: "b"}
	options.Route.RuleSet = []option.RuleSet{first, second}
	digest := runtimeRemoteTestDigest(t, options)
	selected := map[string]*atomic.Int32{"a": new(atomic.Int32), "b": new(atomic.Int32)}
	session := &runtimeSourceDownloadSession{ctx: context.Background(), candidateDigest: digest, dependencyDigest: "original-manager", closeAndWait: func() error { return nil }}
	session.resolve = func(_ context.Context, source option.RuleSet) (http.RoundTripper, error) {
		tag := source.RemoteOptions.HTTPClient.Tag
		return runtimeSourceTestTransport(func(*http.Request) (*http.Response, error) {
			selected[tag].Add(1)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(runtimeTestSourceBytes(tag + ".example")))}, nil
		}), nil
	}
	batch, err := runtimePrepareRemoteSources(context.Background(), options, digest, session)
	if err != nil {
		t.Fatal(err)
	}
	if selected["a"].Load() != 1 || selected["b"].Load() != 1 || len(batch) != 2 {
		t.Fatal("per-rule selected egress was conflated")
	}
	realm := runtimeRealmDependencyOptions()
	realm.Outbounds[2].Options.(*option.Hysteria2OutboundOptions).Realm.HTTPClient = &option.HTTPClientOptions{Tag: "rule-set"}
	realm.HTTPClients = []option.HTTPClient{{Tag: "rule-set"}}
	if _, err := runtimeDownloadClientDigest(t.Context(), realm, option.HTTPClientOptions{Version: 1}); err != nil {
		t.Fatal("a user HTTP client tag collided with the download client", err)
	}
}

func runtimeDueSourceFixture(t *testing.T, handler http.HandlerFunc) (*runtimeTestFixture, *runtimeSourceProducer) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	initial := filepath.Join(t.TempDir(), "sites.json")
	r3SourceWrite(t, initial, runtimeTestSourceBytes("seed.example"))
	set := fmt.Sprintf(`{"type":"remote","tag":"sites","format":"source","url":%q,"initial_path":%q,"http_client":"direct"}`, server.URL, initial)
	content := strings.Replace(string(runtimeTestConfig(1080, "example.org")), `{"type":"inline","tag":"sites","rules":[{"domain_suffix":["example.org"]}]}`, set, 1)
	config := []byte(strings.Replace(content, `"outbounds":`, `"http_clients":[{"tag":"direct"}],"outbounds":`, 1))
	f := r3SourceFixture(t, config, nil, nil, false, func(f *runtimeTestFixture) { r3SourceHoldWorkerActivation(t, f) })
	producer := runtimeTestProducer(t, f)
	for id := range producer.remoteNext {
		producer.remoteNext[id] = time.Now().Add(-time.Second)
	}
	return f, producer
}

func TestRuntimeRemoteSourceErrorSurvivesUnrelatedEdit(t *testing.T) {
	var requests atomic.Int32
	f, producer := runtimeDueSourceFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	_, old := f.acquire(t)
	if _, retry := producer.refresh(); retry {
		t.Fatal("a failed download must respect the update interval")
	}
	before, ok := old.RuntimeLocalRuleSetStatus("sites")
	if !ok || before.LastError == "" {
		t.Fatal("download failed without an error status", before)
	}
	edit := bytes.Replace(f.content, []byte(`"server_port":1080`), []byte(`"server_port":1081`), 1)
	_, request := f.plan(t, edit)
	if op, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request); err != nil || op.Active == op.Before {
		t.Fatal(op, err)
	}
	_, current := f.acquire(t)
	after, ok := current.RuntimeLocalRuleSetStatus("sites")
	if !ok || after.LastError != before.LastError || after.ActiveDigest != before.ActiveDigest || requests.Load() != 1 {
		t.Fatalf("an unrelated edit changed the failed download status: before=%+v after=%+v downloads=%d", before, after, requests.Load())
	}
}

func TestRuntimeRemoteSourceRefreshBetweenPlanAndApply(t *testing.T) {
	var requests atomic.Int32
	f, producer := runtimeDueSourceFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(runtimeTestSourceBytes("seed.example"))
	})
	edit := bytes.Replace(f.content, []byte(`"server_port":1080`), []byte(`"server_port":1081`), 1)
	_, request := f.plan(t, edit)
	snapshot := func() runtimeSourceSnapshot {
		c := f.box.runtime
		c.access.Lock()
		defer c.access.Unlock()
		return c.currentSources[0]
	}
	seed := snapshot()
	before := f.identity()
	if _, retry := producer.refresh(); retry || f.identity() != before || requests.Load() != 1 {
		t.Fatal("same-byte download changed the graph or retried")
	}
	refreshed := snapshot()
	if !refreshed.updated.After(seed.updated) || refreshed.downloadDependencyDigest == seed.downloadDependencyDigest {
		t.Fatal("successful refresh kept the initial file's timestamp or provenance")
	}
	if op, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request); err != nil || op.Active == op.Before {
		t.Fatal(op, err)
	}
	active := snapshot()
	if !active.updated.Equal(refreshed.updated) || active.downloadDependencyDigest != refreshed.downloadDependencyDigest || requests.Load() != 1 {
		t.Fatal("applying the earlier edit undid the scheduled refresh")
	}
}

func TestRuntimeRemoteSourceDueAcrossSelection(t *testing.T) {
	var requests atomic.Int32
	first := newRuntimeTestBarrier()
	f, producer := runtimeDueSourceFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			first.block()
		}
		_, _ = w.Write(runtimeTestSourceBytes("updated.example"))
	})
	retry := make(chan bool, 1)
	go func() {
		_, again := producer.refresh()
		retry <- again
	}()
	defer first.open()
	runtimeTestWait(t, first.entered, "scheduled source download")
	_, view := f.acquire(t)
	if !f.box.runtime.SelectRuntimeOutbound(view.componentIDs["outbound:select"], "select", "b") {
		t.Fatal("could not switch during the download")
	}
	active := f.identity()
	first.open()
	if !<-retry || f.identity() != active {
		t.Fatal("the stale download must defer to the new selection")
	}
	_, again := producer.refresh()
	_, current := f.acquire(t)
	setNow, ok := current.router.RuleSet("sites")
	if again || requests.Load() != 2 || !ok || !setNow.Match(&adapter.InboundContext{Domain: "updated.example"}) || f.identity().ControlRevision != active.ControlRevision {
		t.Fatalf("the due refresh did not publish on retry, fetches=%d retry=%t", requests.Load(), again)
	}
}

func TestRuntimeRemoteSourceEditsDownloadOnlyNewSources(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write(runtimeTestSourceBytes("example.net"))
	}))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	initial := filepath.Join(dir, C.RuleSetTagPlaceholder+".json")
	if err := os.WriteFile(filepath.Join(dir, "sites.json"), runtimeTestSourceBytes("example.org"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := func(tag, client string) string {
		return fmt.Sprintf(`{"type":"remote","tag":%q,"format":"source","url":%q,"http_client":%q}`, tag, server.URL, client)
	}
	inlineClient := strings.Replace(set("added", "direct"), `"http_client":"direct"`, `"http_client":{"version":1}`, 1)
	detour := strings.Replace(set("added", "direct"), `"http_client":"direct"`, `"download_detour":"a"`, 1)
	config := func(port int, dns string, added ...string) []byte {
		inline := `{"type":"inline","tag":"sites","rules":[{"domain_suffix":["example.org"]}]}`
		sites := strings.Replace(set("sites", "direct"), "{", fmt.Sprintf(`{"initial_path":%q,`, initial), 1)
		sites = strings.Replace(sites, server.URL, server.URL+"/"+C.RuleSetTagPlaceholder, 1)
		content := strings.Replace(string(runtimeTestConfig(port, "example.org")), inline, strings.Join(append([]string{sites}, added...), ","), 1)
		content = strings.Replace(content, "192.0.2.53", dns, 1)
		return []byte(strings.Replace(content, `"outbounds":`, `"http_clients":[{"tag":"direct"},{"tag":"proxied","detour":"a"}],"outbounds":`, 1))
	}
	f := newRuntimeTestFixture(t, config(1080, "192.0.2.53"), nil)
	f.start(t)
	next := runtimeTestProducer(t, f).remoteNext
	if plan, _ := f.plan(t, config(1080, "192.0.2.53")); !plan.NoOp || requests.Load() != 0 {
		t.Fatal("reapplying a seeded remote source must preserve the active graph without a download")
	}
	for _, test := range []struct {
		name      string
		content   []byte
		downloads int32
		restart   bool
	}{
		{name: "node", content: config(1081, "192.0.2.53")},
		{name: "extend tags", content: bytes.Replace(config(1080, "192.0.2.53"), []byte(`"tag":"sites"`), []byte(`"tag":["added","sites"]`), 1), downloads: 1},
		{name: "DNS", content: config(1080, "192.0.2.54")},
		{name: "node and source through another client", content: config(1081, "192.0.2.53", set("added", "direct")), downloads: 1},
		{name: "node and source with an inline client", content: config(1081, "192.0.2.53", inlineClient), downloads: 1},
		{name: "node and source that detours through it", content: config(1081, "192.0.2.53", detour), restart: true},
		{name: "node and source through it", content: config(1081, "192.0.2.53", set("added", "proxied")), restart: true},
		{name: "DNS and source that resolves with it", content: config(1080, "192.0.2.54", set("added", "direct")), restart: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests.Store(0)
			plan, err := f.box.PlanRuntimeConfig(t.Context(), "actor-a", f.identity(), test.content)
			if err != nil {
				t.Fatal(err)
			}
			if test.restart {
				if plan.Applicable || len(plan.Errors) != 1 || plan.Errors[0].Code != "RESTART_REQUIRED" || plan.Errors[0].Path != "route.rule_set" {
					t.Fatalf("expected a source restart, got %+v", plan)
				}
			} else if !plan.Applicable {
				t.Fatalf("unrelated edit was rejected: %+v", plan.Errors)
			}
			if requests.Load() != test.downloads {
				t.Fatalf("made %d downloads, want %d", requests.Load(), test.downloads)
			}
		})
	}
	_, apply := f.plan(t, config(1081, "192.0.2.53", set("added", "direct")))
	if operation, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", apply); err != nil || operation.Active == operation.Before {
		t.Fatalf("adding a source: %+v / %v", operation, err)
	}
	// An edit must not postpone the update of a source that it kept.
	added := runtimeTestProducer(t, f).remoteNext
	if len(added) != 2 {
		t.Fatalf("scheduled %d sources, want 2", len(added))
	}
	for identity, deadline := range next {
		if !added[identity].Equal(deadline) {
			t.Fatal("edit changed the update schedule of a retained source")
		}
	}
}

func TestRuntimeStartupPrefersSameURLCacheOverInitialPath(t *testing.T) {
	const address = "http://192.0.2.5/rules/"
	matching := sha256.Sum256([]byte(address + "sites"))
	other := sha256.Sum256([]byte(address + "other"))
	seed := runtimeTestSourceBytes("seed.example")
	download := runtimeTestSourceBytes("download.example")
	for _, test := range []struct {
		name              string
		initial           []byte
		content           []byte
		urlHash           []byte
		want              []byte
		constructionError string
	}{
		{"same URL", seed, download, matching[:], download, ""},
		{"invalid encoding", seed, []byte("{"), matching[:], seed, ""},
		{"invalid rule", seed, []byte(`{"version":3,"rules":[{"ip_cidr":["invalid"]}]}`), matching[:], seed, ""},
		{"different URL", seed, download, other[:], seed, ""},
		{"no URL proof", seed, download, nil, seed, ""},
		{"no cache entry", seed, nil, nil, seed, ""},
		{"cache without seed", nil, download, matching[:], download, ""},
		{"cache with malformed seed", []byte("{"), download, matching[:], download, ""},
		{"missing seed without cache support", nil, nil, nil, nil, "remote initial source is unavailable"},
		{"malformed seed without cache support", []byte("{"), nil, nil, nil, "initial runtime source preparation failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			initialPath := filepath.Join(dir, "sites.json")
			if test.initial != nil {
				if err := os.WriteFile(initialPath, test.initial, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cachePath := filepath.Join(dir, "cache.db")
			updated := time.Now().Truncate(time.Second).Add(-time.Hour)
			if test.content != nil {
				t.Run("store", func(t *testing.T) {
					if err := runtimeFakeIPCleanupReopen(t, cachePath).SaveRuleSet("sites", &adapter.SavedBinary{
						Content: test.content, URLHash: test.urlHash, LastUpdated: updated,
					}); err != nil {
						t.Fatal(err)
					}
				})
			}
			construct := func(t *testing.T) (*runtimeTestFixture, Options, *atomic.Int32) {
				t.Helper()
				var dials atomic.Int32
				f, options := newRuntimeTestConstruction(t, runtimeWithIdleBoundOutbound(runtimeTestConfig(1080, "seed.example")), func(outbound *runtimeTestSocks) error {
					outbound.dialHook = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
						dials.Add(1)
						return nil, errors.New("startup download is unexpected")
					}
					return nil
				})
				options.Route.RuleSet = runtimeRemoteTestOptions().Route.RuleSet
				remote := &options.Route.RuleSet[0].RemoteOptions
				remote.URL = address + C.RuleSetTagPlaceholder
				remote.InitialPath = filepath.Join(dir, C.RuleSetTagPlaceholder+".json")
				options.HTTPClients = []option.HTTPClient{{Tag: "fetch", Version: 1, Detour: "a"}}
				options.Route.DefaultHTTPClient = "fetch"
				return f, options, &dials
			}
			if test.constructionError != "" {
				_, options, _ := construct(t)
				instance, err := New(options)
				if instance != nil {
					t.Cleanup(func() { _ = instance.CloseWithResult() })
				}
				if err == nil || !strings.Contains(err.Error(), test.constructionError) {
					t.Fatalf("construction returned %v, want %s", err, test.constructionError)
				}
				return
			}

			// This second tag can only use its own cache entry. Rejecting the
			// first tag's cache must not force archive to read its missing seed.
			archive := runtimeTestSourceBytes("archive.example")
			t.Run("store archive", func(t *testing.T) {
				hash := sha256.Sum256([]byte(address + "archive"))
				if err := runtimeFakeIPCleanupReopen(t, cachePath).SaveRuleSet("archive", &adapter.SavedBinary{
					Content: archive, URLHash: hash[:], LastUpdated: updated,
				}); err != nil {
					t.Fatal(err)
				}
			})
			start := func(t *testing.T, want []byte) {
				t.Helper()
				f, options, dials := construct(t)
				options.Route.RuleSet[0].Tag = []string{"sites", "archive"}
				options.Experimental = &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{Enabled: true, Path: cachePath}}
				runtimeResourceNew(t, f, options)
				f.start(t)
				_, view := f.acquire(t)
				for _, expected := range []struct {
					tag     string
					content []byte
				}{{"sites", want}, {"archive", archive}} {
					status, ok := view.RuntimeLocalRuleSetStatus(expected.tag)
					if !ok || status.ActiveDigest != runtimeDigest(expected.content) {
						t.Fatalf("got rule set %s %+v, want digest %s", expected.tag, status, runtimeDigest(expected.content))
					}
				}
				f.box.runtime.access.Lock()
				sources := f.box.runtime.currentSources
				f.box.runtime.access.Unlock()
				if len(sources) != 2 {
					t.Fatalf("got %d active sources, want two", len(sources))
				}
				for _, source := range sources {
					if source.tag == "archive" || bytes.Equal(want, download) {
						if source.path != "" || !source.updated.Equal(updated) {
							t.Fatalf("%s cache did not retain its download timestamp and independence from the initial file", source.tag)
						}
					} else if source.path != initialPath {
						t.Fatal("selected initial file lost its source path")
					}
				}
				if dials.Load() != 0 {
					t.Fatalf("startup fetched %d times", dials.Load())
				}
			}
			t.Run("start", func(t *testing.T) { start(t, test.want) })
			if test.name == "no cache entry" || test.name == "same URL" {
				changedSeed := runtimeTestSourceBytes("changed-seed.example")
				if err := os.WriteFile(initialPath, changedSeed, 0o600); err != nil {
					t.Fatal(err)
				}
				want := changedSeed
				if test.name == "same URL" {
					want = download
				}
				t.Run("restart after changing seed", func(t *testing.T) { start(t, want) })
			}
		})
	}
}

func TestRuntimeStartupLoadsRemoteSourcesBeforeTraffic(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inboundAddress := listener.Addr().(*net.TCPAddr)
	listener.Close()
	accepts := func() bool {
		conn, err := net.Dial("tcp", inboundAddress.String())
		if err == nil {
			conn.Close()
		}
		return err == nil
	}
	var requests atomic.Int32
	var early, failing atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		if accepts() {
			early.Store(true)
		}
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(runtimeTestSourceBytes("example.net"))
	}))
	t.Cleanup(server.Close)
	cachePath := filepath.Join(t.TempDir(), "cache.db")
	config := func(port int, inbounds string) []byte {
		remote := fmt.Sprintf(`{"type":"remote","tag":"sites","format":"source","url":%q}`, server.URL)
		content := strings.Replace(string(runtimeTestConfig(port, "example.org")), `{"type":"inline","tag":"sites","rules":[{"domain_suffix":["example.org"]}]}`, remote, 1)
		return []byte(strings.Replace(content, `"outbounds":`, fmt.Sprintf(`"http_clients":[{"tag":"direct"}],"experimental":{"cache_file":{"enabled":true,"path":%q}},%s"outbounds":`, cachePath, inbounds), 1))
	}
	inbounds := fmt.Sprintf(`"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":%d}],`, inboundAddress.Port)
	create := func(t *testing.T) *runtimeTestFixture {
		f, options := newRuntimeTestConstruction(t, config(1080, ""), nil)
		mixed.RegisterInbound(service.FromContext[adapter.InboundRegistry](f.ctx).(*inbound.Registry))
		if err := json.UnmarshalContext(f.ctx, config(1080, inbounds), &options.Options); err != nil {
			t.Fatal(err)
		}
		runtimeResourceNew(t, f, options)
		return f
	}
	for _, test := range []struct {
		name           string
		failing, fails bool
		badCache       []byte
		downloads      int32
	}{
		{name: "failed download", failing: true, fails: true, downloads: 1},
		{name: "download", downloads: 1},
		{name: "cache", failing: true},
		{name: "unreadable cache", badCache: []byte("{"), downloads: 1},
		{name: "invalid cached rule", badCache: []byte(`{"version":3,"rules":[{"ip_cidr":["invalid"]}]}`), downloads: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests.Store(0)
			failing.Store(test.failing)
			if test.badCache != nil {
				t.Run("corrupt", func(t *testing.T) {
					if err := runtimeFakeIPCleanupReopen(t, cachePath).SaveRuleSet("sites", &adapter.SavedBinary{Content: test.badCache, LastUpdated: time.Now()}); err != nil {
						t.Fatal(err)
					}
				})
			}
			f := create(t)
			persisted := false
			if err := f.box.BindRuntimePersistenceOptions(func(RuntimeIdentity, []byte) error { persisted = true; return nil }, "exact_configuration_file", true); err != nil {
				t.Fatal(err)
			}
			err := f.box.Start()
			if (err != nil) != test.fails {
				t.Fatalf("start: %v", err)
			}
			if early.Load() || accepts() == test.fails {
				t.Fatal("the inbound did not wait for the rule set")
			}
			if requests.Load() != test.downloads {
				t.Fatalf("made %d downloads, want %d", requests.Load(), test.downloads)
			}
			if test.fails {
				return
			}
			_, view := f.acquire(t)
			set, _ := view.Router().RuleSet("sites")
			if !strings.Contains(set.String(), "example.net") {
				t.Fatalf("unexpected rule set: %s", set)
			}
			loaded, present := view.RuntimeLocalRuleSetStatus("sites")
			if !present || loaded.ActiveDigest != runtimeDigest(runtimeTestSourceBytes("example.net")) || loaded.Revision != view.Identity().Revision || loaded.WatcherState != "managed-source" {
				t.Fatalf("rule-set status does not describe accepted remote bytes: %+v", loaded)
			}
			if persisted {
				t.Fatal("start wrote the configuration back")
			}
			f.box.runtime.access.Lock()
			pending := f.box.runtime.runtimeSourcePersistencePendingLocked()
			f.box.runtime.access.Unlock()
			if pending {
				t.Fatal("start blocked periodic updates")
			}
			_, apply := f.plan(t, config(1081, inbounds))
			if operation, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", apply); err != nil || operation.Active == operation.Before || !persisted {
				t.Fatalf("edit after start: %+v / %v", operation, err)
			}
			if requests.Load() != test.downloads {
				t.Fatal("the edit downloaded the rule set again")
			}
		})
	}
	t.Run("late cache write after URL replacement", func(t *testing.T) {
		failing.Store(false)
		f := create(t)
		f.start(t)
		switchURL := func(path string) []runtimeSourceSnapshot {
			content := bytes.Replace(config(1080, inbounds), []byte(server.URL), []byte(server.URL+path), 1)
			_, request := f.plan(t, content)
			if op, err := f.box.ApplyRuntimeConfig(t.Context(), "actor-a", request); err != nil || op.Active == op.Before {
				t.Fatalf("switch source: %+v / %v", op, err)
			}
			f.box.runtime.access.Lock()
			defer f.box.runtime.access.Unlock()
			return f.box.runtime.currentSources
		}
		old := switchURL("/one")
		switchURL("/two")
		// Resume a refresh paused between accepting the old download and saving it.
		f.box.cacheRuntimeSources(nil, old)
		cached := service.FromContext[adapter.CacheFile](f.box.runtime.ctx).LoadRuleSet("sites", runtimeSourceByteLimit)
		want := sha256.Sum256([]byte(server.URL + "/two"))
		if cached == nil || !bytes.Equal(cached.URLHash, want[:]) {
			t.Fatal("the old download replaced the accepted source in the restart cache")
		}
	})
}

func TestRuntimeCloseInterruptsStartupDownload(t *testing.T) {
	entered := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		close(entered)
		<-request.Context().Done()
	}))
	t.Cleanup(server.Close)
	remote := fmt.Sprintf(`{"type":"remote","tag":"sites","format":"source","url":%q,"http_client":{"version":1}}`, server.URL)
	f := newRuntimeTestFixture(t, []byte(strings.Replace(string(runtimeTestConfig(1080, "example.org")), `{"type":"inline","tag":"sites","rules":[{"domain_suffix":["example.org"]}]}`, remote, 1)), nil)
	started := make(chan error, 1)
	go func() { started <- f.box.Start() }()
	select {
	case <-entered:
	case err := <-started:
		t.Fatalf("start: %v", err)
	}
	begin := time.Now()
	if err := f.box.CloseWithResult(); err != nil {
		t.Fatal(err)
	}
	if err := <-started; err == nil {
		t.Fatal("start succeeded after close")
	}
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Fatalf("close waited %s for the download", elapsed)
	}
}

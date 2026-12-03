package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

type nativeReuseSource struct {
	Run     int64             `json:"run"`
	Attempt int               `json:"attempt"`
	Smoke   *nativeRunAttempt `json:"smoke,omitempty"`
}

type nativeRunAttempt struct {
	Run     int64 `json:"run"`
	Attempt int   `json:"attempt"`
}

type nativeArtifactOrigin struct {
	ArtifactID     int64  `json:"artifactId"`
	ArtifactSHA256 string `json:"artifactSha256"`
	RunID          int64  `json:"runId"`
	RunAttempt     int    `json:"runAttempt"`
	WorkflowCommit string `json:"workflowCommit"`
	JobID          int64  `json:"jobId"`
}
type nativePlatformArtifacts struct {
	Archive                                      nativeArtifactOrigin  `json:"archive"`
	Smoke                                        nativeArtifactOrigin  `json:"smoke"`
	Peer                                         *nativeArtifactOrigin `json:"-"`
	archiveMetadata, smokeMetadata, peerMetadata publisherArtifactMetadata
}
type nativePlatformOrigins map[string]nativePlatformArtifacts

const (
	darwinARMPlatform     = "darwin-arm64"
	darwinARMBuildJob     = "Build Darwin binaries (arm64, xcode-27)"
	darwinARMBuildStep    = "Checkout reviewed Darwin ARM build tools"
	darwinARMStageStep    = "Stage exact frozen Darwin ARM64 archive"
	nativeSmokeDownload   = "Download exact same-run native archive"
	nativeSmokeStep       = "Execute final-package Cronet smoke"
	nativeSmokeUploadStep = "Upload actual smoke receipt"
)

// These are the published Actions job and artifact names, including matrix fields.
var nativeArtifactJobs = map[string]struct{ archive, build, consumer string }{
	"linux-amd64-purego": {"binary-linux_amd64-purego", "Build binary (linux, amd64, purego, true)", "linux"},
	"linux-arm64-purego": {"binary-linux_arm64-purego", "Build binary (linux, arm64, purego, true)", ""},
	"windows-amd64":      {"binary-windows_amd64", "Build Windows binaries (amd64, true)", "win"},
	"darwin-amd64":       {"binary-darwin_amd64", "Build Darwin binaries (amd64, macos-26-intel)", "mac-x64"},
	"darwin-arm64":       {"binary-darwin_arm64", "Build Darwin binaries (arm64, macos-15)", "mac-arm64"},
}

func parseNativeReuseSources(raw string) (map[string]nativeReuseSource, error) {
	var selected map[string]nativeReuseSource
	var input map[string]any
	if err := uniqueJSON(strings.NewReader(raw), &input); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), &selected); err != nil {
		return nil, err
	}
	// The canonical form also rejects unknown or case-aliased keys and explicit null.
	encoded, err := json.Marshal(selected)
	if err != nil {
		return nil, err
	}
	var canonical map[string]any
	if err := uniqueJSON(bytes.NewReader(encoded), &canonical); err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(input, canonical) {
		return nil, fmt.Errorf("unexpected field in native selection")
	}
	if err := validNativeSelection(selected); err != nil {
		return nil, err
	}
	return selected, nil
}

func validNativeSelection(reuse map[string]nativeReuseSource) error {
	if len(reuse) != len(nativeArtifactJobs) {
		return fmt.Errorf("all five native archive and smoke sources are required")
	}
	for platform := range nativeArtifactJobs {
		s, ok := reuse[platform]
		if !ok || s.Run <= 0 || s.Attempt <= 0 || (s.Smoke != nil && (s.Smoke.Run <= 0 || s.Smoke.Attempt <= 0)) {
			return fmt.Errorf("invalid native source for %s", platform)
		}
	}
	return nil
}

func nativeProductCheckout(root string) (string, error) {
	source := os.Getenv("NATIVE_SOURCE_SHA")
	if source == "" {
		if os.Getenv("NATIVE_RELEASE_TAG") != "" || os.Getenv("NATIVE_REUSE_SOURCES") != "" {
			return "", fmt.Errorf("incomplete native release inputs")
		}
		source = os.Getenv("GITHUB_SHA")
		return source, verifyProducerCheckout(root, source)
	}
	if _, err := parseNativeReuseSources(os.Getenv("NATIVE_REUSE_SOURCES")); err != nil {
		return "", err
	}
	return nativeFrozenCheckout(root, source)
}

func nativeFrozenCheckout(root, source string) (string, error) {
	controller := os.Getenv("GITHUB_SHA")
	if !sourceCommit.MatchString(source) || !sourceCommit.MatchString(controller) {
		return "", fmt.Errorf("invalid native source or controller SHA")
	}
	if os.Getenv("GITHUB_EVENT_NAME") != "workflow_dispatch" || os.Getenv("GITHUB_REPOSITORY") != repository || os.Getenv("GITHUB_REPOSITORY_ID") != repositoryID ||
		os.Getenv("GITHUB_WORKFLOW_SHA") != controller || os.Getenv("GITHUB_WORKFLOW_REF") != repository+"/"+nativeBuildWorkflow+"@"+os.Getenv("GITHUB_REF") ||
		!strings.HasPrefix(os.Getenv("NATIVE_RELEASE_TAG"), "v") {
		return "", fmt.Errorf("invalid reviewed native workflow identity")
	}
	if source == controller && os.Getenv("GITHUB_REF") != "refs/tags/"+os.Getenv("NATIVE_RELEASE_TAG") {
		return "", fmt.Errorf("native production requires the frozen tag workflow")
	}
	if err := verifyCleanProductCheckout(root, source, git); err != nil {
		return "", err
	}
	tag, err := git(root, "rev-parse", "refs/tags/"+os.Getenv("NATIVE_RELEASE_TAG")+"^{commit}")
	if err != nil || strings.TrimSpace(string(tag)) != source {
		return "", fmt.Errorf("selected native checkout and local release tag differ")
	}
	return source, nil
}

func nativeControllerSchema() string {
	if root := os.Getenv("NATIVE_POLICY_ROOT"); root != "" {
		return filepath.Join(root, nativeIndexSchema)
	}
	return nativeIndexSchema
}

type nativeRemoteJob struct {
	ID         int64                                       `json:"id"`
	Name       string                                      `json:"name"`
	Run        int64                                       `json:"run_id"`
	Attempt    int                                         `json:"run_attempt"`
	SHA        string                                      `json:"head_sha"`
	Status     string                                      `json:"status"`
	Conclusion string                                      `json:"conclusion"`
	Started    time.Time                                   `json:"started_at"`
	Completed  time.Time                                   `json:"completed_at"`
	Steps      []struct{ Name, Status, Conclusion string } `json:"steps"`
}
type nativeAttemptArtifacts struct {
	sha       string
	start     time.Time
	jobs      []nativeRemoteJob
	artifacts []publisherArtifactMetadata
	succeeded bool
}

func readNativeAttempt(read githubReader, source, tag, controller string, runID int64, attempt int, previousDarwinPair bool) (*nativeAttemptArtifacts, error) {
	base := fmt.Sprintf("%s/actions/runs/%d", publisherRepositoryPath, runID)
	endpoint := fmt.Sprintf("%s/attempts/%d", base, attempt)
	var run struct {
		publisherRunMetadata
		ID     int64  `json:"id"`
		Branch string `json:"head_branch"`
	}
	if err := read(endpoint, &run); err != nil {
		return nil, err
	}
	start, err := time.Parse(time.RFC3339, run.RunStartedAt)
	frozen := run.HeadSHA == source && run.Branch == tag
	standalone := controller != "" && controller != source && run.Branch != "" &&
		run.Branch != tag && run.Status == "completed" && run.Conclusion != ""
	if err != nil || run.ID != runID || run.Attempt != attempt || run.Repository.ID != run.HeadRepository.ID || strconv.FormatInt(run.Repository.ID, 10) != repositoryID ||
		run.Path != nativeBuildWorkflow || run.Event != "workflow_dispatch" || (!frozen && !standalone) {
		return nil, fmt.Errorf("native attempt %d/%d does not identify the requested frozen source or reviewed smoke controller", runID, attempt)
	}
	if !frozen && run.HeadSHA != controller {
		// Only Reuse may select an older build and its successful same-attempt
		// smoke together. The smoke executes the Core with the frozen source's tools.
		if !previousDarwinPair || run.HeadSHA == source || run.Conclusion != "success" || os.Getenv("GITHUB_REF") != "refs/heads/"+run.Branch {
			return nil, fmt.Errorf("native attempt %d/%d is not from the reviewed controller", runID, attempt)
		}
		if err := verifyPreviousDarwinController(read, run.HeadSHA, controller); err != nil {
			return nil, err
		}
	}
	jobs, err := githubPages[nativeRemoteJob](read, endpoint+"/jobs", "jobs", 1000)
	if err != nil {
		return nil, err
	}
	artifacts, err := githubPages[publisherArtifactMetadata](read, base+"/artifacts", "artifacts", 1000)
	if err != nil {
		return nil, err
	}
	return &nativeAttemptArtifacts{run.HeadSHA, start, jobs, artifacts, run.Conclusion == "success"}, nil
}

func verifyPreviousDarwinController(read githubReader, previous, controller string) error {
	if !sourceCommit.MatchString(previous) || !sourceCommit.MatchString(controller) || previous == controller {
		return fmt.Errorf("invalid previous Darwin ARM controller identity")
	}
	var history struct {
		Status    string
		BehindBy  int                  `json:"behind_by"`
		MergeBase struct{ SHA string } `json:"merge_base_commit"`
	}
	if err := read(publisherRepositoryPath+"/compare/"+previous+"..."+controller, &history); err != nil {
		return err
	}
	if history.Status != "ahead" || history.BehindBy != 0 || history.MergeBase.SHA != previous {
		return fmt.Errorf("previous Darwin ARM controller is not an ancestor of the reviewed controller")
	}
	var buildBlob string
	for _, commit := range []string{previous, controller} {
		var file struct{ Path, Type, SHA string }
		if err := read(publisherRepositoryPath+"/contents/"+nativeBuildWorkflow+"?ref="+commit, &file); err != nil {
			return err
		}
		if file.Path != nativeBuildWorkflow || file.Type != "file" || !sourceCommit.MatchString(file.SHA) || buildBlob != "" && buildBlob != file.SHA {
			return fmt.Errorf("previous Darwin ARM build workflow differs from the reviewed controller")
		}
		buildBlob = file.SHA
	}
	return nil
}

func (a *nativeAttemptArtifacts) selectArtifact(run int64, attempt int, jobName, stepName, artifactName string, additionalSteps ...string) (nativeArtifactOrigin, publisherArtifactMetadata, error) {
	var origin nativeArtifactOrigin
	var artifact publisherArtifactMetadata
	var job *nativeRemoteJob
	for i := range a.jobs {
		j := &a.jobs[i]
		if j.Name != jobName {
			continue
		}
		if job != nil || j.ID <= 0 || j.SHA != a.sha || j.Run != run || j.Attempt != attempt || j.Status != "completed" || j.Conclusion != "success" ||
			j.Started.Before(a.start) || j.Completed.Before(j.Started) {
			return origin, artifact, fmt.Errorf("missing, duplicated or stale producer job for %s in %d/%d", artifactName, run, attempt)
		}
		for _, name := range append([]string{stepName}, additionalSteps...) {
			successes := 0
			for _, step := range j.Steps {
				if step.Name == name && step.Status == "completed" && step.Conclusion == "success" {
					successes++
				}
			}
			if successes != 1 {
				return origin, artifact, fmt.Errorf("missing successful %s for %s", name, artifactName)
			}
		}
		job = j
	}
	if job == nil {
		return origin, artifact, fmt.Errorf("no producer job for %s", artifactName)
	}
	for _, item := range a.artifacts {
		if item.Name != artifactName {
			continue
		}
		created, err := time.Parse(time.RFC3339, item.CreatedAt)
		if err != nil {
			return origin, artifact, err
		}
		// Actions reports job timestamps at whole-second precision.
		created = created.Truncate(time.Second)
		if created.Before(job.Started.Truncate(time.Second)) || created.After(job.Completed.Truncate(time.Second)) {
			continue
		}
		if artifact.ID != 0 || item.ID <= 0 || item.Expired == nil || *item.Expired || item.Size <= 0 || item.Size > publisherScratchLimit ||
			!peerDigest.MatchString(item.Digest) || item.WorkflowRun.ID != run || item.WorkflowRun.HeadSHA != a.sha {
			return origin, artifact, fmt.Errorf("ambiguous, expired or unbound Actions artifact %s", artifactName)
		}
		artifact = item
	}
	if artifact.ID == 0 {
		return origin, artifact, fmt.Errorf("no %s in the successful job's time window", artifactName)
	}
	return nativeArtifactOrigin{artifact.ID, strings.TrimPrefix(artifact.Digest, "sha256:"), run, attempt, a.sha, job.ID}, artifact, nil
}

type nativeArtifactReader struct {
	read                    githubReader
	source, tag, controller string
	allowPreviousDarwinPair bool

	reuse    map[string]nativeReuseSource
	attempts map[nativeAttemptKey]*nativeAttemptArtifacts
}

type nativeAttemptKey struct {
	run        int64
	attempt    int
	controller string
}

func (r *nativeArtifactReader) platform(platform, kind string) (nativeArtifactOrigin, publisherArtifactMetadata, error) {
	job, ok := nativeArtifactJobs[platform]
	var empty nativeArtifactOrigin
	var meta publisherArtifactMetadata
	if !ok || (kind != "archive" && kind != "smoke" && !(kind == "peer" && platform == "linux-amd64-purego")) {
		return empty, meta, fmt.Errorf("unknown native platform or artifact kind")
	}
	selection, ok := r.reuse[platform]
	if !ok {
		return empty, meta, fmt.Errorf("platform %s has no source", platform)
	}
	separateSmoke := selection.Smoke != nil
	var controller string
	if platform == darwinARMPlatform {
		controller = r.controller
	}
	if kind != "archive" && separateSmoke {
		selection.Run, selection.Attempt = selection.Smoke.Run, selection.Smoke.Attempt
	}
	key := nativeAttemptKey{selection.Run, selection.Attempt, controller}
	data := r.attempts[key]
	if data == nil {
		var err error
		previousDarwinPair := r.allowPreviousDarwinPair && platform == darwinARMPlatform && !separateSmoke
		data, err = readNativeAttempt(r.read, r.source, r.tag, controller, selection.Run, selection.Attempt, previousDarwinPair)
		if err != nil {
			return empty, meta, err
		}
		if r.attempts == nil {
			r.attempts = make(map[nativeAttemptKey]*nativeAttemptArtifacts)
		}
		r.attempts[key] = data
	}
	alternateBuild := platform == darwinARMPlatform && slices.ContainsFunc(data.jobs, func(job nativeRemoteJob) bool {
		return job.Name == darwinARMBuildJob
	})
	if kind == "archive" {
		if data.sha != r.source || alternateBuild {
			return data.selectArtifact(selection.Run, selection.Attempt, darwinARMBuildJob, "Upload artifact", job.archive,
				darwinARMBuildStep, "Build", "Seal Darwin native candidate before archive", "Collect actual native archive receipt")
		}
		return data.selectArtifact(selection.Run, selection.Attempt, job.build, "Upload artifact", job.archive)
	}
	if kind == "peer" {
		return data.selectArtifact(selection.Run, selection.Attempt, nativeSmokeJob(platform), "Preserve sanitized native peer receipt only", "native-controlled-peer")
	}
	var additionalSteps []string
	if data.sha != r.source || (!separateSmoke && alternateBuild) {
		if !data.succeeded {
			return empty, meta, fmt.Errorf("reviewed Darwin ARM smoke attempt did not succeed")
		}
		archiveStep := nativeSmokeDownload
		if separateSmoke {
			archiveStep = darwinARMStageStep
		}
		additionalSteps = []string{archiveStep, nativeSmokeStep}
	}
	return data.selectArtifact(selection.Run, selection.Attempt, nativeSmokeJob(platform), nativeSmokeUploadStep, "smoke-"+platform, additionalSteps...)
}

func nativeSmokeJob(platform string) string {
	return "Native final-package Cronet and gVisor smoke (" + platform + ")"
}

func loadNativePlatformArtifacts(read githubReader, source, tag, controller string, runID int64, attempt int, reuse map[string]nativeReuseSource) (nativePlatformOrigins, error) {
	if !sourceCommit.MatchString(source) || !sourceCommit.MatchString(controller) || runID <= 0 || attempt <= 0 {
		return nil, fmt.Errorf("invalid assembly source or controller identity")
	}
	if err := validNativeSelection(reuse); err != nil {
		return nil, err
	}
	r := nativeArtifactReader{read: read, source: source, tag: tag, controller: controller, reuse: reuse, allowPreviousDarwinPair: true}
	return r.all()
}

func (r *nativeArtifactReader) all() (nativePlatformOrigins, error) {
	out := nativePlatformOrigins{}
	for platform, info := range nativeArtifactJobs {
		archive, archiveMetadata, err := r.platform(platform, "archive")
		if err != nil {
			return nil, err
		}
		smoke, smokeMetadata, err := r.platform(platform, "smoke")
		if err != nil {
			return nil, err
		}
		pair := nativePlatformArtifacts{Archive: archive, Smoke: smoke, archiveMetadata: archiveMetadata, smokeMetadata: smokeMetadata}
		if platform == "linux-amd64-purego" {
			peer, peerMetadata, err := r.platform(platform, "peer")
			if err != nil {
				return nil, err
			}
			pair.Peer = &peer
			pair.peerMetadata = peerMetadata
		}
		out[info.archive] = pair
	}
	return out, nil
}

func (origins nativePlatformOrigins) forRow(target string) (nativePlatformArtifacts, error) {
	platform := strings.Replace(target, "/", "-", 1)
	if strings.HasPrefix(platform, "linux-") {
		platform += "-purego"
	}
	selection, ok := origins[nativeArtifactJobs[platform].archive]
	if !ok {
		return selection, fmt.Errorf("missing trusted artifact origins for %s", target)
	}
	return selection, nil
}

func (origins nativePlatformOrigins) artifactMetadata() map[string]publisherArtifactMetadata {
	out := make(map[string]publisherArtifactMetadata, 2*len(origins)+1)
	for _, pair := range origins {
		out[pair.archiveMetadata.Name] = pair.archiveMetadata
		out[pair.smokeMetadata.Name] = pair.smokeMetadata
		if pair.Peer != nil {
			out[pair.peerMetadata.Name] = pair.peerMetadata
		}
	}
	return out
}

func (origins nativePlatformOrigins) jobs() map[string]any {
	jobs := map[string]any{}
	for key, info := range nativeArtifactJobs {
		if info.consumer != "" {
			jobs[info.consumer] = map[string]any{"id": json.Number(strconv.FormatInt(origins[info.archive].Smoke.JobID, 10)), "name": nativeSmokeJob(key)}
		}
	}
	return jobs
}

func (o nativeArtifactOrigin) producer() map[string]any {
	return map[string]any{"runId": json.Number(strconv.FormatInt(o.RunID, 10)), "runAttempt": json.Number(strconv.Itoa(o.RunAttempt))}
}

// Stage only the selected original ZIP members in a private directory. The
// candidate manifest predates the native row and pins the actual archive.
func stageNativeOriginals(ctx context.Context, dir, source, tree, version string, origins nativePlatformOrigins, measured map[string]readResult) error {
	return withPublisherStorage(dir, func(storage *publisherStorage) error {
		p := publisher{ctx: ctx, storage: storage}
		for platform, info := range nativeArtifactJobs {
			target := strings.TrimSuffix(platform, "-purego")
			base := "sing-box-" + version + "-" + target
			pair := origins[info.archive]
			for _, input := range []struct {
				kind   string
				origin nativeArtifactOrigin
				meta   publisherArtifactMetadata
			}{{"archive", pair.Archive, pair.archiveMetadata}, {"smoke", pair.Smoke, pair.smokeMetadata}} {
				meta := input.meta
				sub := filepath.Join(dir, meta.Name)
				if err := os.Mkdir(sub, 0o700); err != nil {
					return err
				}
				err := p.withArchive(meta, func(z *artifactZIP) error {
					return extractNativeOriginal(z, sub, info.archive, input.kind, base, source, tree, input.origin, measured, false)
				})
				if err != nil {
					return fmt.Errorf("%s: %w", meta.Name, err)
				}
			}
		}
		return nil
	})
}

func extractNativeOriginal(z *artifactZIP, dir, artifact, kind, base, source, tree string, origin nativeArtifactOrigin, payloads map[string]readResult, retainPayload bool) error {
	payload := base + ".tar.gz"
	if strings.HasPrefix(artifact, "binary-windows_") {
		payload = base + ".zip"
	}
	rowName := "native-row-" + base + ".json"
	var manifest map[string]any
	var rowPresent bool
	var actual *readResult
	for _, member := range z.members {
		name := member.Name
		if kind == "archive" && name == payload && actual == nil {
			if member.UncompressedSize64 > publisherScratchLimit {
				return fmt.Errorf("oversized native archive %s", name)
			}
			var measured readResult
			var err error
			if retainPayload {
				measured, err = retainNativeOriginalMember(z, dir, member)
			} else {
				measured, err = z.copyMember(member, io.Discard)
			}
			if err != nil {
				return err
			}
			actual = &measured
		} else if name == rowName && !rowPresent {
			if member.UncompressedSize64 > publisherJSONLimit {
				return fmt.Errorf("oversized native row %s", name)
			}
			if _, err := retainNativeOriginalMember(z, dir, member); err != nil {
				return err
			}
			rowPresent = true
		} else if kind == "archive" && strings.HasPrefix(name, "polaris-candidate-manifest-") && strings.HasSuffix(name, ".json") && filepath.Base(name) == name && manifest == nil {
			if _, err := publisherMember(z, member, io.Discard, publisherJSONLimit, &manifest); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("unexpected or duplicate native source member %s", name)
		}
	}
	if !rowPresent {
		return fmt.Errorf("missing native row %s", rowName)
	}
	if kind == "smoke" {
		return nil
	}
	if actual == nil || !nativeCandidateManifestMatches(manifest, origin, source, tree, payload, actual.SHA256, actual.Bytes) {
		return fmt.Errorf("native candidate manifest differs from the original attempt or archive bytes")
	}
	payloads[payload] = *actual
	return nil
}

func retainNativeOriginalMember(z *artifactZIP, dir string, member *zip.File) (readResult, error) {
	f, err := os.OpenFile(filepath.Join(dir, member.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return readResult{}, err
	}
	measured, err := z.copyMember(member, f)
	return measured, errors.Join(err, f.Close())
}

func nativeCandidateManifestMatches(manifest map[string]any, origin nativeArtifactOrigin, source, tree, name, sha string, size int64) bool {
	return nativeFieldsMatch(manifest, map[string]any{
		"schema": "polaris-upstream-candidate-files-v1", "repository": repository, "repositoryId": json.Number(repositoryID),
		"sourceCommit": source, "sourceTree": tree, "workflowRunId": strconv.FormatInt(origin.RunID, 10), "workflowAttempt": strconv.Itoa(origin.RunAttempt),
		"files": []any{map[string]any{"path": name, "sha256": sha, "bytes": json.Number(strconv.FormatInt(size, 10))}},
	})
}

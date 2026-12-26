package main

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type nativeReuseSource struct {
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
	Archive         nativeArtifactOrigin `json:"archive"`
	archiveMetadata publisherArtifactMetadata
}
type nativePlatformOrigins map[string]nativePlatformArtifacts

// These are the published Actions job and artifact names, including matrix fields.
var nativeArtifactJobs = map[string]struct{ archive, build, consumer string }{
	"linux-amd64-purego": {"binary-linux_amd64-purego", "Build binary (linux, amd64, purego, true)", "linux"},
	"linux-arm64-purego": {"binary-linux_arm64-purego", "Build binary (linux, arm64, purego, true)", ""},
	"windows-amd64":      {"binary-windows_amd64", "Build Windows binaries (amd64, true)", "win"},
	"darwin-amd64":       {"binary-darwin_amd64", "Build Darwin binaries (amd64, macos-26-intel)", "mac-x64"},
	"darwin-arm64":       {"binary-darwin_arm64", "Build Darwin binaries (arm64, macos-26)", "mac-arm64"},
}

func parseNativeReuseSources(raw string) (map[string]nativeReuseSource, error) {
	var selected map[string]nativeReuseSource
	// json/v2 matches member names exactly and rejects duplicate names.
	if err := jsonv2.Unmarshal([]byte(raw), &selected, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	if err := validNativeSelection(selected); err != nil {
		return nil, err
	}
	return selected, nil
}

func validNativeSelection(reuse map[string]nativeReuseSource) error {
	if len(reuse) != len(nativeArtifactJobs) {
		return fmt.Errorf("all five native archive sources are required")
	}
	for platform := range nativeArtifactJobs {
		s, ok := reuse[platform]
		if !ok || s.Run <= 0 || s.Attempt <= 0 {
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
	controller := os.Getenv("GITHUB_SHA")
	_, err := parseNativeReuseSources(os.Getenv("NATIVE_REUSE_SOURCES"))
	if err != nil {
		return "", err
	}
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
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Run        int64     `json:"run_id"`
	Attempt    int       `json:"run_attempt"`
	SHA        string    `json:"head_sha"`
	Status     string    `json:"status"`
	Conclusion string    `json:"conclusion"`
	Started    time.Time `json:"started_at"`
	Completed  time.Time `json:"completed_at"`
}
type nativeAttemptArtifacts struct {
	sha       string
	start     time.Time
	jobs      []nativeRemoteJob
	artifacts []publisherArtifactMetadata
}

func readNativeAttempt(read githubReader, source, tag string, runID int64, attempt int) (*nativeAttemptArtifacts, error) {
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
	if err != nil || run.ID != runID || run.Attempt != attempt || run.Repository.ID != run.HeadRepository.ID || strconv.FormatInt(run.Repository.ID, 10) != repositoryID ||
		run.HeadSHA != source || run.Path != nativeBuildWorkflow || run.Event != "workflow_dispatch" || run.Branch != tag {
		return nil, fmt.Errorf("native attempt %d/%d does not identify the requested tag, commit and repository", runID, attempt)
	}
	jobs, err := githubPages[nativeRemoteJob](read, endpoint+"/jobs", "jobs", 1000)
	if err != nil {
		return nil, err
	}
	artifacts, err := githubPages[publisherArtifactMetadata](read, base+"/artifacts", "artifacts", 1000)
	if err != nil {
		return nil, err
	}
	return &nativeAttemptArtifacts{source, start, jobs, artifacts}, nil
}

func (a *nativeAttemptArtifacts) selectArtifact(run int64, attempt int, jobName, artifactName string) (nativeArtifactOrigin, publisherArtifactMetadata, error) {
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
			!publisherArtifactDigest.MatchString(item.Digest) || item.WorkflowRun.ID != run || item.WorkflowRun.HeadSHA != a.sha {
			return origin, artifact, fmt.Errorf("ambiguous, expired or unbound Actions artifact %s", artifactName)
		}
		artifact = item
	}
	if artifact.ID == 0 {
		return origin, artifact, fmt.Errorf("no %s in the successful job's time window", artifactName)
	}
	return nativeArtifactOrigin{artifact.ID, strings.TrimPrefix(artifact.Digest, "sha256:"), run, attempt, a.sha, job.ID}, artifact, nil
}

func loadNativePlatformArtifacts(read githubReader, source, tag, controller string, runID int64, attempt int, reuse map[string]nativeReuseSource) (nativePlatformOrigins, error) {
	if !sourceCommit.MatchString(source) || !sourceCommit.MatchString(controller) || runID <= 0 || attempt <= 0 {
		return nil, fmt.Errorf("invalid assembly source or controller identity")
	}
	if err := validNativeSelection(reuse); err != nil {
		return nil, err
	}
	origins := make(nativePlatformOrigins, len(reuse))
	attempts := make(map[nativeReuseSource]*nativeAttemptArtifacts)
	for platform, info := range nativeArtifactJobs {
		selected := reuse[platform]
		data := attempts[selected]
		if data == nil {
			var err error
			data, err = readNativeAttempt(read, source, tag, selected.Run, selected.Attempt)
			if err != nil {
				return nil, err
			}
			attempts[selected] = data
		}
		origin, metadata, err := data.selectArtifact(selected.Run, selected.Attempt, info.build, info.archive)
		if err != nil {
			return nil, err
		}
		origins[info.archive] = nativePlatformArtifacts{Archive: origin, archiveMetadata: metadata}
	}
	return origins, nil
}

func (origins nativePlatformOrigins) jobs() map[string]any {
	jobs := map[string]any{}
	for _, info := range nativeArtifactJobs {
		if info.consumer != "" {
			jobs[info.consumer] = map[string]any{"id": json.Number(strconv.FormatInt(origins[info.archive].Archive.JobID, 10)), "name": info.build}
		}
	}
	return jobs
}

// Stage only the selected original ZIP members in a private directory. The
// candidate manifest predates the native row and pins the actual archive.
func stageNativeOriginals(ctx context.Context, dir, source, tree, version string, origins nativePlatformOrigins, measured map[string]readResult) error {
	return withPublisherStorage(dir, func(storage *publisherStorage) error {
		p := publisher{ctx: ctx, storage: storage}
		for platform, info := range nativeArtifactJobs {
			target := strings.TrimSuffix(platform, "-purego")
			base := "sing-box-" + version + "-" + target
			selected := origins[info.archive]
			sub := filepath.Join(dir, info.archive)
			if err := os.Mkdir(sub, 0o700); err != nil {
				return err
			}
			err := p.withArchive(selected.archiveMetadata, func(z *artifactZIP) error {
				return extractNativeOriginal(z, sub, info.archive, base, source, tree, selected.Archive, measured)
			})
			if err != nil {
				return fmt.Errorf("%s: %w", info.archive, err)
			}
		}
		return nil
	})
}

func extractNativeOriginal(z *artifactZIP, dir, artifact, base, source, tree string, origin nativeArtifactOrigin, payloads map[string]readResult) error {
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
		if name == payload && actual == nil {
			if member.UncompressedSize64 > publisherScratchLimit {
				return fmt.Errorf("oversized native archive %s", name)
			}
			measured, err := z.copyMember(member, io.Discard)
			if err != nil {
				return err
			}
			actual = &measured
		} else if name == rowName && !rowPresent {
			if member.UncompressedSize64 > publisherJSONLimit {
				return fmt.Errorf("oversized native row %s", name)
			}
			f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			_, cpErr := z.copyMember(member, f)
			if err = errors.Join(cpErr, f.Close()); err != nil {
				return err
			}
			rowPresent = true
		} else if strings.HasPrefix(name, "polaris-candidate-manifest-") && strings.HasSuffix(name, ".json") && filepath.Base(name) == name && manifest == nil {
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
	if actual == nil || !nativeCandidateManifestMatches(manifest, origin, source, tree, payload, actual.SHA256, actual.Bytes) {
		return fmt.Errorf("native candidate manifest differs from the original attempt or archive bytes")
	}
	payloads[payload] = *actual
	return nil
}

func nativeCandidateManifestMatches(manifest map[string]any, origin nativeArtifactOrigin, source, tree, name, sha string, size int64) bool {
	return nativeFieldsMatch(manifest, map[string]any{
		"schema": "polaris-upstream-candidate-files-v1", "repository": repository, "repositoryId": json.Number(repositoryID),
		"sourceCommit": source, "sourceTree": tree, "workflowRunId": strconv.FormatInt(origin.RunID, 10), "workflowAttempt": strconv.Itoa(origin.RunAttempt),
		"files": []any{map[string]any{"path": name, "sha256": sha, "bytes": json.Number(strconv.FormatInt(size, 10))}},
	})
}

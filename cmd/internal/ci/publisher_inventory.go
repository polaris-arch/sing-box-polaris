package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/badversion"
)

type publisherRunMetadata struct {
	Repository struct {
		ID int64 `json:"id"`
	} `json:"repository"`
	HeadRepository struct {
		ID int64 `json:"id"`
	} `json:"head_repository"`
	HeadBranch   string `json:"head_branch"`
	HeadSHA      string `json:"head_sha"`
	Path         string `json:"path"`
	Status       string `json:"status"`
	Conclusion   string `json:"conclusion"`
	Event        string `json:"event"`
	Attempt      int    `json:"run_attempt"`
	RunStartedAt string `json:"run_started_at"`
}

type publisherArtifactMetadata struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Size        int64  `json:"size_in_bytes"`
	Digest      string `json:"digest"`
	Expired     *bool  `json:"expired"`
	CreatedAt   string `json:"created_at"`
	WorkflowRun struct {
		ID      int64  `json:"id"`
		HeadSHA string `json:"head_sha"`
	} `json:"workflow_run"`
}

type publisherFile struct {
	Bytes                 int64          `json:"bytes"`
	SHA256                string         `json:"sha256"`
	ReleaseName           *string        `json:"releaseName"`
	Disposition           string         `json:"publicationDisposition"`
	DistributionMaterials map[string]any `json:"distributionMaterials,omitempty"`
}

// A reviewed private record has an explicit null name. Keep missing fields
// distinguishable from that null and from a genuine zero-length member.
func (file *publisherFile) UnmarshalJSON(raw []byte) error {
	type equivalent publisherFile
	input := struct {
		*equivalent
		Length *int64          `json:"bytes"`
		Name   json.RawMessage `json:"releaseName"`
	}{equivalent: (*equivalent)(file)}
	if err := uniqueJSON(bytes.NewReader(raw), &input); err != nil {
		return err
	}
	if input.Length == nil || input.Name == nil {
		return fmt.Errorf("reviewed file size or release name missing")
	}
	file.Bytes = *input.Length
	return json.Unmarshal(input.Name, &file.ReleaseName)
}

type publisherArtifact struct {
	Origin        *nativeArtifactOrigin `json:"origin,omitempty"`
	nativeRowSHA  string
	ID            int64                     `json:"id"`
	ArchiveBytes  int64                     `json:"archiveBytes"`
	ArchiveSHA256 string                    `json:"archiveSha256"`
	Files         map[string]*publisherFile `json:"files"`
	fileOrder     []string
}

type publisherRun struct {
	ID            string                        `json:"id"`
	Attempt       int                           `json:"attempt"`
	Workflow      string                        `json:"workflow"`
	Artifacts     map[string]*publisherArtifact `json:"artifacts"`
	artifactOrder []string
}

type publisherInventory struct {
	Repository            string                   `json:"repository"`
	RepositoryID          int64                    `json:"repositoryId"`
	Version               string                   `json:"version"`
	SourceCommit          string                   `json:"sourceCommit"`
	ScopeSHA256           string                   `json:"scopeSha256"`
	Reviewed              bool                     `json:"reviewed"`
	Runs                  map[string]*publisherRun `json:"runs"`
	SourceTree            string                   `json:"sourceTree"`
	Tag                   string                   `json:"tag"`
	TagObject             string                   `json:"tagObject"`
	DistributionMaterials map[string]any           `json:"distributionMaterials"`
}

type publisherNativeArchive struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type publisherScope struct {
	Workflow string `json:"workflow"`
	Rules    map[string][]struct {
		Pattern string `json:"pattern"`
		Count   int    `json:"count"`
		match   *regexp.Regexp
	} `json:"payloadRules"`
}

var (
	publisherLiteralVersion = regexp.MustCompile(`polaris\\?-(?:alpha|beta|rc)\\?\.\d+`)
	publisherTemplateToken  = regexp.MustCompile(`\{[A-Za-z_]\w*\}`)
)

func publisherReleaseScope(version string) (publisherScope, string, error) {
	var scopes map[string]publisherScope
	data, err := os.ReadFile(publisherScopeFile)
	if err != nil {
		return publisherScope{}, "", err
	}
	if err := uniqueJSON(bytes.NewReader(data), &scopes); err != nil {
		return publisherScope{}, "", err
	}
	scope, ok := scopes["all"]
	if !ok || scope.Workflow == "" || len(scope.Rules) == 0 {
		return publisherScope{}, "", fmt.Errorf("all producer scope missing")
	}
	for _, current := range scopes {
		for _, rules := range current.Rules {
			for i := range rules {
				rule := &rules[i]
				if strings.Count(rule.Pattern, "{version}") > 1 || publisherLiteralVersion.MatchString(rule.Pattern) ||
					publisherTemplateToken.MatchString(strings.ReplaceAll(rule.Pattern, "{version}", "")) || rule.Count <= 0 {
					return publisherScope{}, "", fmt.Errorf("invalid producer scope version template or count")
				}
				pattern := strings.ReplaceAll(rule.Pattern, "{version}", regexp.QuoteMeta(version))
				rule.match, err = regexp.Compile("^(?:" + pattern + ")$")
				if err != nil {
					return publisherScope{}, "", err
				}
			}
		}
	}
	return scope, sha256Hex(data), nil
}

func producerEvidenceFile(member string) bool {
	basename := path.Base(member)
	return strings.HasPrefix(basename, "polaris-candidate-manifest-") || strings.HasPrefix(basename, "native-row-")
}

func (p *publisher) publication(artifact, member string) (*string, string, error) {
	if producerEvidenceFile(member) || artifact == "publisher-run-receipt" || artifact == "native-controlled-peer" {
		return nil, "producer-evidence", nil
	}
	if artifact == publisherIndexArtifact {
		if member == publisherIndexFile {
			name := publisherIndexFile
			return &name, "upstream-public-index", nil
		}
		return nil, "audited-source-and-index", nil
	}
	if !strings.HasPrefix(artifact, "binary-") {
		return nil, "", fmt.Errorf("unknown public artifact: %s", artifact)
	}
	name, err := publicProductName(path.Base(member))
	if err != nil {
		return nil, "", err
	}
	if !strings.HasPrefix(name, "sing-box-polaris-") || strings.Count(name, p.version) != 1 {
		return nil, "", fmt.Errorf("unknown public product filename or exact Polaris version: %s", name)
	}
	name = strings.Replace(name, p.version, p.publicVersion, 1)
	return &name, "upstream-public-product", nil
}

func (scope publisherScope) verifyFiles(artifact string, files map[string]*publisherFile) error {
	payloads := make(map[string]bool)
	for member := range files {
		if !producerEvidenceFile(member) {
			payloads[member] = false
		}
	}
	if strings.HasPrefix(artifact, "smoke-") {
		if len(payloads) != 0 || len(files) != 1 {
			return fmt.Errorf("smoke evidence scope mismatch")
		}
		return nil
	}
	matched := 0
	for _, rule := range scope.Rules[artifact] {
		count := 0
		for member, alreadyMatched := range payloads {
			if rule.match.MatchString(member) {
				if alreadyMatched {
					return fmt.Errorf("overlapping package/file scope: %s", artifact)
				}
				payloads[member] = true
				count++
			}
		}
		if count != rule.Count {
			return fmt.Errorf("required package/file scope mismatch: %s", artifact)
		}
		matched += count
	}
	if matched != len(payloads) {
		return fmt.Errorf("unlisted payload file in %s", artifact)
	}
	return nil
}

func (p *publisher) artifactInventory(metadata publisherArtifactMetadata, attempt int, producerReceipt *map[string]any, origin *nativeArtifactOrigin) (*publisherArtifact, error) {
	record := &publisherArtifact{
		Origin: origin, ID: metadata.ID, ArchiveBytes: metadata.Size, ArchiveSHA256: metadata.Digest,
		Files: make(map[string]*publisherFile),
	}
	var manifest map[string]any
	err := p.withArchive(metadata, func(archive *artifactZIP) error {
		for _, member := range archive.members {
			relative := member.Name
			if strings.HasSuffix(relative, "/") {
				if _, err := publisherMember(archive, member, nil, 0, nil); err != nil {
					return err
				}
				continue
			}
			p.storage.state["member"] = relative
			name, disposition, err := p.publication(metadata.Name, relative)
			if err != nil {
				return err
			}
			var provenance map[string]any
			var evidence any
			candidate := strings.HasPrefix(path.Base(relative), "polaris-candidate-manifest-")
			isReceipt := metadata.Name == "publisher-run-receipt" && relative == "publisher-run-receipt.json"
			isRow := origin != nil && strings.HasPrefix(path.Base(relative), "native-row-")
			if candidate || isReceipt || isRow || metadata.Name == publisherIndexArtifact && relative == publisherIndexFile {
				evidence = &provenance
			}
			var measured readResult
			measure := func(destination io.Writer) error {
				var err error
				measured, err = publisherMember(archive, member, destination, publisherJSONLimit, evidence)
				return err
			}
			if metadata.Name == publisherIndexArtifact {
				target := p.retainedNative(relative)
				if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
					return err
				}
				if err := p.storage.retained(target, int64(member.UncompressedSize64), "retained "+relative, measure); err != nil {
					return err
				}
			} else if err := measure(nil); err != nil {
				return err
			}
			if candidate && origin == nil && (provenance["sourceCommit"] != p.source || fmt.Sprint(provenance["workflowRunId"]) != strconv.FormatInt(metadata.WorkflowRun.ID, 10) ||
				fmt.Sprint(provenance["workflowAttempt"]) != strconv.Itoa(attempt)) {
				return fmt.Errorf("candidate manifest source/run mismatch")
			}
			if candidate && origin != nil {
				if manifest != nil {
					return fmt.Errorf("ambiguous candidate manifests: %s", metadata.Name)
				}
				manifest = provenance
			}
			if isRow {
				if record.nativeRowSHA != "" {
					return fmt.Errorf("ambiguous native row in %s", metadata.Name)
				}
				record.nativeRowSHA, err = publisherNativeRowHash(provenance, strings.HasPrefix(metadata.Name, "smoke-"))
				if err != nil {
					return err
				}
			}
			if isReceipt {
				*producerReceipt = provenance
			}
			record.Files[relative] = &publisherFile{Bytes: measured.Bytes, SHA256: measured.SHA256, ReleaseName: name, Disposition: disposition}
			record.fileOrder = append(record.fileOrder, relative)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(record.Files) == 0 {
		return nil, fmt.Errorf("empty artifact")
	}
	if origin != nil && strings.HasPrefix(metadata.Name, "binary-") {
		for relative, file := range record.Files {
			if file.ReleaseName != nil && !nativeCandidateManifestMatches(manifest, *origin, p.source, p.sourceTree, relative, file.SHA256, file.Bytes) {
				return nil, fmt.Errorf("candidate manifest differs from selected archive: %s", metadata.Name)
			}
		}
	}
	return record, nil
}

// Assembly adds the public archive basename and enriches a producer row with
// its native smoke proof. Compare everything else to the selected member.
func publisherNativeRowHash(row map[string]any, smoke bool) (string, error) {
	archive, ok := row["archive"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("native row archive missing")
	}
	archiveName, _ := archive["name"].(string)
	publicName, err := publicProductName(archiveName)
	if err != nil || archive["releaseName"] != nil && archive["releaseName"] != publicName {
		return "", fmt.Errorf("native row release name differs")
	}
	archive["releaseName"] = publicName
	if !smoke {
		row = maps.Clone(row)
		delete(row, "trustedExecution")
		delete(row, "finalPackageCronetSmoke")
	}
	data, err := nativeCanonicalJSON(row)
	if err != nil {
		return "", err
	}
	return sha256Hex(data), nil
}

type publisherProducer struct {
	run       publisherRunMetadata
	id        int64
	artifacts map[string]publisherArtifactMetadata
	receipt   *publisherArtifact
	reuse     map[string]nativeReuseSource
}

// The assembly receipt is emitted by the reviewed workflow. Its selection and
// version are independent of the origins claimed by the index under review.
func (p *publisher) prepareProducer() (*publisherProducer, error) {
	runPath := publisherRepositoryPath + "/actions/runs/" + p.allRun
	var run publisherRunMetadata
	if err := p.get(runPath, &run); err != nil {
		return nil, err
	}
	if strconv.FormatInt(run.Repository.ID, 10) != repositoryID || strconv.FormatInt(run.HeadRepository.ID, 10) != repositoryID ||
		run.Path != nativeBuildWorkflow || run.Status != "completed" || run.Conclusion != "success" || run.Event != "workflow_dispatch" || run.Attempt < 1 {
		return nil, fmt.Errorf("foreign, unsuccessful or non-dispatched build workflow")
	}
	tagged := strings.HasPrefix(run.HeadBranch, "v") && badversion.IsCanonicalPolaris(run.HeadBranch[1:])
	if tagged && run.HeadSHA != p.source || !tagged && (run.HeadBranch == "" || run.HeadSHA != os.Getenv("GITHUB_SHA") || !sourceCommit.MatchString(run.HeadSHA)) {
		return nil, fmt.Errorf("unexpected source or controller revision for build workflow")
	}
	id, err := strconv.ParseInt(p.allRun, 10, 64)
	if err != nil {
		return nil, err
	}
	start, err := time.Parse(time.RFC3339Nano, run.RunStartedAt)
	if err != nil {
		return nil, err
	}
	artifacts, err := githubPages[publisherArtifactMetadata](p.get, runPath+"/artifacts", "artifacts", 1000)
	if err != nil {
		return nil, err
	}
	input := &publisherProducer{run: run, id: id, artifacts: make(map[string]publisherArtifactMetadata)}
	for _, art := range artifacts {
		created, err := time.Parse(time.RFC3339Nano, art.CreatedAt)
		if err == nil && created.Before(start) {
			continue // GitHub's run-level listing also includes prior attempts.
		}
		if art.Expired == nil || *art.Expired || err != nil || created.Before(start) ||
			art.ID <= 0 || input.artifacts[art.Name].ID != 0 ||
			art.WorkflowRun.ID != id || art.WorkflowRun.HeadSHA != run.HeadSHA {
			return nil, fmt.Errorf("expired, duplicate, stale or foreign artifact: %s", art.Name)
		}
		input.artifacts[art.Name] = art
	}
	const name = "publisher-run-receipt"
	meta, ok := input.artifacts[name]
	if !ok {
		return nil, fmt.Errorf("producer input receipt missing")
	}
	var receipt map[string]any
	input.receipt, err = p.artifactInventory(meta, run.Attempt, &receipt, nil)
	if err != nil {
		return nil, err
	}
	version, _ := receipt["version"].(string)
	if !badversion.IsCanonicalPolaris(version) || tagged && run.HeadBranch != "v"+version {
		return nil, fmt.Errorf("producer version differs from canonical tag")
	}
	selection, selected := receipt["reuseSources"].(map[string]any)
	if !tagged || selected {
		if !selected || len(selection) == 0 {
			return nil, fmt.Errorf("selected producer workflow lacks reuse sources")
		}
		encoded, err := json.Marshal(selection)
		if err != nil {
			return nil, err
		}
		input.reuse, err = parseNativeReuseSources(string(encoded))
		if err != nil {
			return nil, fmt.Errorf("invalid producer reuse selection: %w", err)
		}
		delete(receipt, "reuseSources")
	}
	expected := map[string]any{
		"repository": repository, "repositoryId": json.Number(repositoryID), "sourceCommit": p.source,
		"runId": p.allRun, "attempt": json.Number(strconv.Itoa(run.Attempt)), "version": version, "build": "All", "role": "all",
	}
	if !reflect.DeepEqual(receipt, expected) {
		return nil, fmt.Errorf("producer scope/input receipt missing or inconsistent")
	}
	p.version, p.tag = version, "v"+version
	p.publicVersion = strings.Replace(version, "-polaris-", "-", 1)
	p.receiptFile = "polaris-github-release-receipt-" + version + ".json"
	return input, nil
}

func (p *publisher) inventory(input *publisherProducer) (*publisherInventory, error) {
	scope, scopeSHA, err := publisherReleaseScope(p.version)
	if err != nil {
		return nil, err
	}
	run := input.run
	if run.Path != scope.Workflow {
		return nil, fmt.Errorf("workflow differs from producer scope")
	}
	var selection nativePlatformOrigins
	var origins map[string]nativeArtifactOrigin
	if input.reuse != nil {
		if len(input.artifacts) != 2 || input.artifacts[publisherIndexArtifact].ID == 0 {
			return nil, fmt.Errorf("expected only the assembly receipt and native index")
		}
		selection, err = loadNativePlatformArtifacts(p.get, p.source, p.tag, run.HeadSHA, input.id, run.Attempt, input.reuse)
		if err != nil {
			return nil, err
		}
		maps.Copy(input.artifacts, selection.artifactMetadata())
		origins = make(map[string]nativeArtifactOrigin)
		for platform, job := range nativeArtifactJobs {
			pair := selection[job.archive]
			origins[job.archive], origins["smoke-"+platform] = pair.Archive, pair.Smoke
			if pair.Peer != nil {
				origins["native-controlled-peer"] = *pair.Peer
			}
		}
	}
	if len(input.artifacts) != len(scope.Rules) {
		return nil, fmt.Errorf("incomplete Actions artifact scope")
	}
	entry := &publisherRun{ID: p.allRun, Attempt: run.Attempt, Workflow: run.Path, Artifacts: make(map[string]*publisherArtifact)}
	seenIDs := make(map[int64]bool)
	for _, name := range slices.Sorted(maps.Keys(input.artifacts)) {
		id := input.artifacts[name].ID
		if seenIDs[id] {
			return nil, fmt.Errorf("duplicate selected artifact ID: %d", id)
		}
		seenIDs[id] = true
		if _, exists := scope.Rules[name]; !exists {
			return nil, fmt.Errorf("unexpected Actions artifact: %s", name)
		}
		record := input.receipt
		if name != "publisher-run-receipt" {
			attempt := run.Attempt
			var origin *nativeArtifactOrigin
			if selected, found := origins[name]; found {
				attempt, origin = selected.RunAttempt, &selected
			}
			record, err = p.artifactInventory(input.artifacts[name], attempt, nil, origin)
			if err != nil {
				return nil, err
			}
		}
		if err := scope.verifyFiles(name, record.Files); err != nil {
			return nil, err
		}
		entry.Artifacts[name] = record
		entry.artifactOrder = append(entry.artifactOrder, name)
	}
	repoID, _ := strconv.ParseInt(repositoryID, 10, 64)
	result := &publisherInventory{
		Repository: repository, RepositoryID: repoID, Version: p.version, SourceCommit: p.source,
		ScopeSHA256: scopeSHA, Runs: map[string]*publisherRun{"all": entry}, SourceTree: p.sourceTree, Tag: p.tag, TagObject: p.tagObject,
	}
	jobs := func() ([]map[string]any, error) {
		return githubPages[map[string]any](p.get, fmt.Sprintf("%s/actions/runs/%s/attempts/%d/jobs", publisherRepositoryPath, p.allRun, run.Attempt), "jobs", 1000)
	}
	if err := p.bindNativeIndex(result, input.id, jobs, selection, run.HeadSHA); err != nil {
		return nil, err
	}
	return result, nil
}

func (p *publisher) retainedNative(name string) string {
	return filepath.Join(p.storage.root, "all", publisherIndexArtifact, filepath.FromSlash(name))
}

func (p *publisher) copyNativeAudit() error {
	files, err := os.ReadDir(p.retainedNative(""))
	if err != nil {
		return err
	}
	for _, file := range files {
		if !file.IsDir() {
			if err := p.storage.copy(p.retainedNative(file.Name()), filepath.Join(p.audit, file.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *publisher) bindNativeIndex(result *publisherInventory, runID int64, jobs func() ([]map[string]any, error), origins nativePlatformOrigins, controller string) error {
	filename := p.retainedNative(publisherIndexFile)
	input, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer input.Close()
	run := result.Runs["all"]
	if origins != nil {
		err = validateSelectedNativeIndex(input, p.sourceRoot, p.source, p.sourceTree, p.tag, p.tagObject, runID, run.Attempt, run.Workflow, controller, origins, downloadOwnedReplacement)
	} else {
		err = p.validateNative(input, p.sourceRoot, p.source, p.sourceTree, p.tag, p.tagObject, runID, run.Attempt, run.Workflow, jobs)
	}
	if err != nil {
		return err
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var index struct {
		Platforms             []json.RawMessage `json:"platforms"`
		SourceArchive         map[string]any    `json:"sourceArchive"`
		DistributionMaterials map[string]any    `json:"distributionMaterials"`
	}
	if err := uniqueJSON(input, &index); err != nil {
		return err
	}
	records := make([]publisherNativeArchive, 0, len(index.Platforms)+1)
	for _, raw := range index.Platforms {
		var row struct{ Archive publisherNativeArchive }
		if err := uniqueJSON(bytes.NewReader(raw), &row); err != nil {
			return err
		}
		if origins != nil {
			var content map[string]any
			if err := uniqueJSON(bytes.NewReader(raw), &content); err != nil {
				return err
			}
			if err := verifyPublisherNativeRow(run.Artifacts, origins, row.Archive.Name, content); err != nil {
				return err
			}
		}
		records = append(records, row.Archive)
	}
	sourceSize, ok := index.SourceArchive["bytes"].(json.Number)
	if !ok {
		return fmt.Errorf("source archive byte count missing")
	}
	bytes, err := sourceSize.Int64()
	if err != nil {
		return err
	}
	sourceName, _ := index.SourceArchive["name"].(string)
	sourceSHA, _ := index.SourceArchive["sha256"].(string)
	records = append(records, publisherNativeArchive{sourceName, sourceSHA, bytes})
	seen := make(map[string]bool)
	for _, record := range records {
		if seen[record.Name] {
			return fmt.Errorf("duplicate native index name")
		}
		seen[record.Name] = true
		var matches []*publisherFile
		for _, artifact := range run.Artifacts {
			if file := artifact.Files[record.Name]; file != nil {
				matches = append(matches, file)
			}
		}
		if len(matches) != 1 || matches[0].SHA256 != record.SHA256 || matches[0].Bytes != record.Bytes {
			return fmt.Errorf("native index actual hash mismatch")
		}
	}
	indexSHA := run.Artifacts[publisherIndexArtifact].Files[publisherIndexFile].SHA256
	binding, err := nativeCanonicalJSON(index.DistributionMaterials)
	if err != nil {
		return err
	}
	result.DistributionMaterials = map[string]any{
		"sourceArchive": index.SourceArchive,
		"noticeIndex":   map[string]any{"name": publisherIndexFile, "sha256": indexSHA}, "bindingSHA256": sha256Hex(binding),
	}
	for _, artifact := range run.Artifacts {
		for _, file := range artifact.Files {
			if file.ReleaseName != nil {
				file.DistributionMaterials = result.DistributionMaterials
			}
		}
	}
	return nil
}

func verifyPublisherNativeRow(artifacts map[string]*publisherArtifact, platforms nativePlatformOrigins, archiveName string, row map[string]any) error {
	for platform, job := range nativeArtifactJobs {
		binary := job.archive
		if _, selected := platforms[binary]; !selected {
			continue
		}
		archive, smoke := artifacts[binary], artifacts["smoke-"+platform]
		if archive == nil || archive.Files[archiveName] == nil {
			continue
		}
		buildSHA, err := publisherNativeRowHash(row, false)
		if err != nil {
			return err
		}
		smokeSHA, err := publisherNativeRowHash(row, true)
		if err != nil {
			return err
		}
		if smoke == nil || archive.nativeRowSHA != buildSHA || smoke.nativeRowSHA != smokeSHA {
			return fmt.Errorf("native index differs from the selected producer or smoke row: %s", binary)
		}
		return nil
	}
	return fmt.Errorf("no selected native artifact contains %s", archiveName)
}

func (p *publisher) reviewedInventory() (*publisherInventory, error) {
	if !publisherPositiveID.MatchString(p.inventoryRun) || !cronetSHA256.MatchString(p.inventorySHA) {
		return nil, fmt.Errorf("inventory run ID and explicit reviewed inventory SHA-256 required")
	}
	endpoint := publisherRepositoryPath + "/actions/runs/" + p.inventoryRun
	var run publisherRunMetadata
	if err := p.get(endpoint, &run); err != nil {
		return nil, err
	}
	if strconv.FormatInt(run.Repository.ID, 10) != repositoryID || strconv.FormatInt(run.HeadRepository.ID, 10) != repositoryID ||
		run.Path != publisherWorkflow || run.HeadSHA != os.Getenv("GITHUB_SHA") || run.Status != "completed" || run.Conclusion != "success" {
		return nil, fmt.Errorf("foreign, failed or mismatched inventory run")
	}
	artifacts, err := githubPages[publisherArtifactMetadata](p.get, endpoint+"/artifacts", "artifacts", 0)
	if err != nil {
		return nil, err
	}
	matches := slices.DeleteFunc(artifacts, func(artifact publisherArtifactMetadata) bool { return artifact.Name != "github-release-validation" })
	if len(matches) != 1 || matches[0].Expired == nil || *matches[0].Expired {
		return nil, fmt.Errorf("inventory artifact missing, ambiguous or expired")
	}
	var proposal *publisherInventory
	err = p.withArchive(matches[0], func(archive *artifactZIP) error {
		for _, member := range archive.members {
			var evidence any
			if member.Name == "release-inventory-proposal.json" {
				evidence = &proposal
			}
			measured, err := publisherMember(archive, member, nil, publisherProposalLimit, evidence)
			if err != nil {
				return err
			}
			if evidence != nil && measured.SHA256 != p.inventorySHA {
				return fmt.Errorf("inventory differs from explicitly reviewed hash")
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if proposal == nil || proposal.SourceCommit != p.source {
		return nil, fmt.Errorf("reviewed proposal missing or source differs")
	}
	proposal.Reviewed = true
	return proposal, nil
}

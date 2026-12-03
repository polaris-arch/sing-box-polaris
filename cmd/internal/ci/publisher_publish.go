package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

type publisherAsset struct {
	publisherFile
	Role           string `json:"role"`
	Artifact       string `json:"artifact"`
	ArtifactPath   string `json:"artifactPath"`
	SignatureState string `json:"signatureState"`
}

type publisherReceiptDocument struct {
	*publisherInventory
	SignatureState    string           `json:"signatureState"`
	FullSignedRelease bool             `json:"fullSignedRelease"`
	Assets            []publisherAsset `json:"assets"`
}

func (p *publisher) assemble(actual, review *publisherInventory) (*publisherReceiptDocument, error) {
	if !review.Reviewed || !reflect.DeepEqual(actual.DistributionMaterials, review.DistributionMaterials) {
		return nil, fmt.Errorf("public release scope or reviewed shared materials differ")
	}
	if actual.Repository != review.Repository || actual.RepositoryID != review.RepositoryID || actual.Version != review.Version ||
		actual.SourceCommit != review.SourceCommit || actual.SourceTree != review.SourceTree || actual.Tag != review.Tag ||
		actual.TagObject != review.TagObject || actual.ScopeSHA256 != review.ScopeSHA256 {
		return nil, fmt.Errorf("release contract identity differs")
	}
	run, reviewedRun := actual.Runs["all"], review.Runs["all"]
	if len(review.Runs) != 1 || reviewedRun == nil || run.ID != reviewedRun.ID || run.Attempt != reviewedRun.Attempt ||
		len(run.Artifacts) != len(reviewedRun.Artifacts) {
		return nil, fmt.Errorf("reviewed run identity or artifact scope differs")
	}
	outputParent, err := filepath.EvalSymlinks(filepath.Dir(p.output))
	if err != nil {
		return nil, err
	}
	output, err := filepath.Abs(filepath.Join(outputParent, filepath.Base(p.output)))
	if err != nil {
		return nil, err
	}
	audit, err := filepath.EvalSymlinks(p.audit)
	if err != nil {
		return nil, err
	}
	audit, err = filepath.Abs(audit)
	if err != nil {
		return nil, err
	}
	if contains, err := filepath.Rel(output, audit); err != nil || contains == "." || contains != ".." && !strings.HasPrefix(contains, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("audit must be outside public dist")
	}
	if err := os.Mkdir(p.output, 0o755); err != nil {
		return nil, err
	}

	receipt := &publisherReceiptDocument{publisherInventory: actual, SignatureState: "unsigned-builds"}
	destinations := make(map[string]bool)
	for _, artifactName := range run.artifactOrder {
		artifact, expected := run.Artifacts[artifactName], reviewedRun.Artifacts[artifactName]
		if expected == nil || artifact.ID != expected.ID || artifact.ArchiveSHA256 != expected.ArchiveSHA256 ||
			artifact.ArchiveBytes != expected.ArchiveBytes || len(artifact.Files) != len(expected.Files) ||
			!reflect.DeepEqual(artifact.Origin, expected.Origin) {
			return nil, fmt.Errorf("reviewed artifact identity or file scope differs: %s", artifactName)
		}
		for _, relative := range artifact.fileOrder {
			file, reviewed := artifact.Files[relative], expected.Files[relative]
			if reviewed == nil || file.Bytes != reviewed.Bytes || file.SHA256 != reviewed.SHA256 {
				return nil, fmt.Errorf("actual file hash differs: %s", relative)
			}
			if !reflect.DeepEqual(file.DistributionMaterials, reviewed.DistributionMaterials) {
				return nil, fmt.Errorf("reviewed per-payload materials differ: %s", relative)
			}
			name, disposition, err := p.publication(artifactName, relative)
			if err != nil {
				return nil, err
			}
			if !reflect.DeepEqual(name, file.ReleaseName) || !reflect.DeepEqual(name, reviewed.ReleaseName) {
				return nil, fmt.Errorf("public filename differs from source-owned mapping: %s", relative)
			}
			if disposition != file.Disposition || disposition != reviewed.Disposition {
				return nil, fmt.Errorf("publication disposition differs from source-owned mapping: %s", relative)
			}
			if artifactName == publisherIndexArtifact {
				if err := p.storage.copy(p.retainedNative(relative), filepath.Join(p.audit, path.Base(relative))); err != nil {
					return nil, err
				}
			}
			if name == nil {
				continue
			}
			portable, err := portableArtifactPath(*name)
			key := strings.ToLower(*name)
			if err != nil || path.Base(portable) != portable || destinations[key] || (*name != publisherIndexFile && !strings.Contains(*name, p.publicVersion)) || *name == p.receiptFile {
				return nil, fmt.Errorf("invalid or duplicate release filename: %s", *name)
			}
			destinations[key] = true
			receipt.Assets = append(receipt.Assets, publisherAsset{
				publisherFile: *file, Role: "all", Artifact: artifactName,
				ArtifactPath: relative, SignatureState: "unsigned-candidate",
			})
		}
	}
	if len(receipt.Assets) == 0 {
		return nil, fmt.Errorf("empty release")
	}
	if err := p.storage.writeJSON(filepath.Join(p.audit, p.receiptFile), receipt); err != nil {
		return nil, err
	}
	return receipt, nil
}

type publisherRelease struct {
	ID        int64  `json:"id"`
	Tag       string `json:"tag_name"`
	Draft     *bool  `json:"draft"`
	UploadURL string `json:"upload_url"`
	HTMLURL   string `json:"html_url"`
}

func (release publisherRelease) hasIdentity(id int64, tag string) bool {
	return id > 0 && release.ID == id && release.Tag == tag
}

// The REST release list can omit a draft that is already readable by ID.
// Read all pages of the release connection before changing release state.
const publisherReleaseQuery = `query($owner: String!, $name: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    databaseId
    releases(first: 100, after: $cursor, orderBy: {field: CREATED_AT, direction: DESC}) {
      nodes { databaseId tagName isDraft }
      pageInfo { hasNextPage endCursor }
    }
  }
}`

func (p *publisher) checkReleaseListing(expectedDraftID int64) error {
	owner, name, _ := strings.Cut(repository, "/")
	var cursor *string
	cursors := make(map[string]bool)
	foundDraft := false
	for page := 0; page < 10000; page++ {
		payload, err := json.Marshal(map[string]any{
			"query":     publisherReleaseQuery,
			"variables": map[string]any{"owner": owner, "name": name, "cursor": cursor},
		})
		if err != nil {
			return err
		}
		var body bytes.Buffer
		reset := func() error { body.Reset(); return nil }
		_, err = retryGitHubRead(p.ctx, reset, publisherJSONLimit, &p.reads, defaultReadLimits, nil, func(timeout time.Duration) (readResult, error) {
			command := exec.Command("gh", "api", "--include", "--method", "POST", "graphql", "--input", "-")
			command.Stdin = bytes.NewReader(payload)
			return githubReadAttempt(p.ctx, command, &body, publisherJSONLimit, timeout)
		})
		if err != nil {
			return fmt.Errorf("list GitHub releases via GraphQL: %w", err)
		}
		var reply struct {
			Errors []json.RawMessage
			Data   struct {
				Repository struct {
					DatabaseID int64
					Releases   struct {
						Nodes []struct {
							DatabaseID int64
							TagName    *string
							IsDraft    *bool
						}
						PageInfo struct {
							HasNextPage *bool
							EndCursor   string
						}
					}
				}
			}
		}
		if err := uniqueJSON(&body, &reply); err != nil {
			return fmt.Errorf("decode GitHub release listing: %w", err)
		}
		repo := reply.Data.Repository
		releases := repo.Releases
		if len(reply.Errors) != 0 || strconv.FormatInt(repo.DatabaseID, 10) != repositoryID ||
			releases.Nodes == nil || releases.PageInfo.HasNextPage == nil {
			return fmt.Errorf("incomplete GitHub release listing")
		}
		for _, release := range releases.Nodes {
			if release.TagName == nil {
				return fmt.Errorf("incomplete GitHub release listing entry")
			}
			if *release.TagName != p.tag {
				continue
			}
			if expectedDraftID == 0 {
				return fmt.Errorf("existing Release (including draft) will never be changed")
			}
			if foundDraft || release.DatabaseID != expectedDraftID || release.IsDraft == nil || !*release.IsDraft {
				return fmt.Errorf("competing release or draft state changed")
			}
			foundDraft = true
		}
		if !*releases.PageInfo.HasNextPage {
			if expectedDraftID != 0 && !foundDraft {
				return fmt.Errorf("expected draft missing from GitHub release listing")
			}
			return nil
		}
		end := releases.PageInfo.EndCursor
		if end == "" || cursors[end] {
			return fmt.Errorf("GitHub release listing cursor did not advance")
		}
		cursors[end] = true
		cursor = &end
	}
	return fmt.Errorf("GitHub release listing pagination bound exceeded")
}

func publisherUploadEndpoint(release publisherRelease, name string) (string, error) {
	if release.ID <= 0 {
		return "", fmt.Errorf("invalid release ID")
	}
	endpoint, err := url.Parse(strings.TrimSuffix(release.UploadURL, "{?name,label}"))
	required := "/" + publisherRepositoryPath + "/releases/" + strconv.FormatInt(release.ID, 10) + "/assets"
	if err != nil || endpoint.Scheme != "https" || endpoint.User != nil || endpoint.Host != "uploads.github.com" ||
		endpoint.EscapedPath() != required || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.ForceQuery {
		return "", fmt.Errorf("unexpected release upload endpoint")
	}
	basename, err := portableArtifactPath(name)
	if err != nil || basename != path.Base(basename) {
		return "", fmt.Errorf("upload filename must be a basename")
	}
	endpoint.RawQuery = "name=" + strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
	return endpoint.String(), nil
}

func (p *publisher) uploadAssets(actual *publisherInventory, send func(string, string) error) error {
	run := actual.Runs["all"]
	runID, err := strconv.ParseInt(run.ID, 10, 64)
	if err != nil {
		return err
	}
	for _, name := range run.artifactOrder {
		expected := run.Artifacts[name]
		hasPublic := false
		for _, relative := range expected.fileOrder {
			file := expected.Files[relative]
			mapped, disposition, err := p.publication(name, relative)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(mapped, file.ReleaseName) || disposition != file.Disposition {
				return fmt.Errorf("public ZIP mapping changed")
			}
			hasPublic = hasPublic || file.ReleaseName != nil
		}
		if !hasPublic {
			continue
		}
		// The final index was already measured and retained outside the public payload.
		// Do not download its ZIP (which also contains the source archive) again.
		if name == publisherIndexArtifact {
			file := expected.Files[publisherIndexFile]
			filename := filepath.Join(p.audit, publisherIndexFile)
			info, err := os.Lstat(filename)
			if err != nil || !info.Mode().IsRegular() || info.Size() != file.Bytes {
				return fmt.Errorf("retained native index size or type differs")
			}
			if sha, err := fileSHA256(filename); err != nil || sha != file.SHA256 {
				return fmt.Errorf("retained native index bytes differ")
			}
			if err := send(publisherIndexFile, filename); err != nil {
				return err
			}
			continue
		}
		var metadata publisherArtifactMetadata
		if err := p.get(publisherRepositoryPath+"/actions/artifacts/"+strconv.FormatInt(expected.ID, 10), &metadata); err != nil {
			return err
		}
		if metadata.ID != expected.ID || metadata.Name != name || metadata.Digest != expected.ArchiveSHA256 || metadata.Size != expected.ArchiveBytes {
			return fmt.Errorf("public ZIP identity changed")
		}
		expectedRunID, expectedHead := runID, actual.SourceCommit
		if origin := expected.Origin; origin != nil {
			expectedRunID, expectedHead = origin.RunID, origin.WorkflowCommit
		}
		if metadata.Expired == nil || *metadata.Expired || metadata.WorkflowRun.ID != expectedRunID || metadata.WorkflowRun.HeadSHA != expectedHead {
			return fmt.Errorf("public ZIP expired or source changed")
		}
		if err := p.withArchive(metadata, func(archive *artifactZIP) error {
			files := 0
			for _, member := range archive.members {
				if !strings.HasSuffix(member.Name, "/") {
					if expected.Files[member.Name] == nil {
						return fmt.Errorf("public ZIP member scope changed")
					}
					files++
				}
			}
			if files != len(expected.Files) {
				return fmt.Errorf("public ZIP member scope changed")
			}
			for _, member := range archive.members {
				p.storage.state["member"] = member.Name
				if strings.HasSuffix(member.Name, "/") {
					if _, err := publisherMember(archive, member, nil, 0, nil); err != nil {
						return err
					}
					continue
				}
				file := expected.Files[member.Name]
				measure := func(destination io.Writer) error {
					measured, err := publisherMember(archive, member, destination, 0, nil)
					if err != nil {
						return err
					}
					if measured.Bytes != file.Bytes || measured.SHA256 != file.SHA256 {
						return fmt.Errorf("reviewed ZIP member bytes changed: %s", member.Name)
					}
					return nil
				}
				if file.ReleaseName == nil {
					if err := measure(nil); err != nil {
						return err
					}
					continue
				}
				if err := p.storage.temporary(int64(member.UncompressedSize64), "upload "+*file.ReleaseName, func(staged *os.File) error {
					if err := measure(staged); err != nil {
						return err
					}
					return send(*file.ReleaseName, staged.Name())
				}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (p *publisher) publish(actual *publisherInventory, receipt *publisherReceiptDocument) error {
	before, err := p.currentTag()
	if err != nil {
		return err
	}
	var index map[string]any
	if err := publisherReadJSON(filepath.Join(p.audit, publisherIndexFile), &index); err != nil {
		return err
	}
	if err := validatePublicationIndex(index, p.source, p.tag, before, ""); err != nil {
		return err
	}
	releasesPath := publisherRepositoryPath + "/releases"
	if err := p.checkReleaseListing(0); err != nil {
		return err
	}
	expected := make(map[string]publisherAsset, len(receipt.Assets))
	var stagingPeak int64
	for _, asset := range receipt.Assets {
		if asset.ReleaseName == nil || expected[*asset.ReleaseName].ReleaseName != nil {
			return fmt.Errorf("empty or duplicate public receipt")
		}
		expected[*asset.ReleaseName] = asset
		if asset.Artifact == publisherIndexArtifact {
			continue // Already retained and accounted for.
		}
		archiveSize := actual.Runs["all"].Artifacts[asset.Artifact].ArchiveBytes
		if asset.Bytes > p.storage.limit-archiveSize {
			return fmt.Errorf("scratch budget exceeded: maximum single ZIP plus public member before draft creation")
		}
		stagingPeak = max(stagingPeak, archiveSize+asset.Bytes)
	}
	if len(expected) == 0 {
		return fmt.Errorf("empty public receipt")
	}
	if err := p.storage.admit(stagingPeak, "maximum single ZIP plus public member before draft creation"); err != nil {
		return err
	}
	p.storage.live -= stagingPeak
	notes := "GitHub-only unsigned native core prerelease from " + p.source + ".\n\n" +
		"sing-box-polaris is a derivative of the fixed SagerNet upstream, not an official SagerNet release. Original authors and license texts are retained. The validated native asset index is attached to this release. The producer inventory, corresponding source bundle and publication mapping remain in the publisher Actions audit artifact.\n\n" +
		"Audit: https://github.com/" + repository + "/actions/runs/" + os.Getenv("GITHUB_RUN_ID")
	if err := p.requireTag("tag changed before draft creation"); err != nil {
		return err
	}
	p.storage.record(map[string]any{"phase": "draft", "remoteWriteState": "draft-create-outcome-unknown"})
	var release publisherRelease
	// The annotated tag already exists and binds the product. Sending a target
	// SHA can require unrelated workflow permissions for a non-default branch.
	if err := publisherWriteRelease(p.ctx, "POST", releasesPath, map[string]any{
		"tag_name": p.tag, "name": p.tag, "body": notes, "draft": true, "prerelease": true,
	}, &release); err != nil {
		return err
	}
	if release.ID <= 0 || release.Tag != p.tag || release.Draft == nil || !*release.Draft {
		return fmt.Errorf("draft creation response did not confirm the requested release")
	}
	p.storage.record(map[string]any{"phase": "upload", "remoteWriteState": "draft-created", "releaseId": release.ID})
	if err := p.requireTag("tag changed during draft creation; retained as draft"); err != nil {
		return err
	}
	if err := p.uploadAssets(actual, func(name, filename string) error {
		if err := p.requireTag("tag changed before upload; retained as draft"); err != nil {
			return err
		}
		endpoint, err := publisherUploadEndpoint(release, name)
		if err != nil {
			return err
		}
		p.storage.record(map[string]any{"remoteWriteState": "upload-outcome-unknown", "member": name})
		command := exec.CommandContext(p.ctx, "gh", "api", "--method", "POST", endpoint,
			"-H", "Content-Type: application/octet-stream", "--input", filename)
		if err := command.Run(); err != nil {
			return fmt.Errorf("release asset upload failed: %w", err)
		}
		p.storage.record(map[string]any{"remoteWriteState": "draft-uploaded-member", "member": name})
		return nil
	}); err != nil {
		return err
	}

	releasePath := releasesPath + "/" + strconv.FormatInt(release.ID, 10)
	var checked publisherRelease
	if err := p.get(releasePath, &checked); err != nil {
		return err
	}
	if !checked.hasIdentity(release.ID, p.tag) || checked.Draft == nil || !*checked.Draft {
		return fmt.Errorf("draft identity or state changed")
	}
	type uploadedAsset struct {
		Name   string
		State  string
		Digest string
		Size   int64
	}
	assets, err := githubPages[uploadedAsset](p.get, releasePath+"/assets", "", 0)
	if err != nil {
		return err
	}
	if len(assets) != len(expected) {
		return fmt.Errorf("remote asset scope mismatch; retained as draft")
	}
	seen := make(map[string]bool, len(assets))
	for _, asset := range assets {
		planned, found := expected[asset.Name]
		if !found || seen[asset.Name] || asset.State != "uploaded" || asset.Size != planned.Bytes || asset.Digest != "sha256:"+planned.SHA256 {
			return fmt.Errorf("remote bytes, hash or scope mismatch; retained as draft")
		}
		seen[asset.Name] = true
	}
	if err := p.checkReleaseListing(release.ID); err != nil {
		return err
	}
	if err := p.requireTag("tag changed; retained as draft"); err != nil {
		return err
	}
	if err := p.ctx.Err(); err != nil {
		return err
	}
	p.storage.record(map[string]any{"phase": "finalize", "remoteWriteState": "finalization-outcome-unknown"})
	var finalized publisherRelease
	err = publisherWriteRelease(p.ctx, "PATCH", releasePath, map[string]any{"draft": false, "prerelease": true, "make_latest": "false"}, &finalized)
	if err == nil && (!finalized.hasIdentity(release.ID, p.tag) || finalized.Draft == nil || *finalized.Draft) {
		err = fmt.Errorf("finalization response did not confirm the requested release")
	}
	if err != nil {
		// Only this readback may outlive cancellation of the original write.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(p.ctx), 15*time.Second)
		defer cancel()
		var observed publisherRelease
		if readErr := publisherRemoteJSON(ctx, releasePath, &observed, &p.reads); readErr == nil &&
			observed.hasIdentity(release.ID, p.tag) && observed.Draft != nil {
			p.storage.record(map[string]any{"remoteWriteState": "finalization-readback", "observedDraft": observed.Draft, "observedTag": observed.Tag})
		}
		return err
	}
	p.storage.record(map[string]any{"phase": "complete", "remoteWriteState": "published"})
	fmt.Println(finalized.HTMLURL)
	return nil
}

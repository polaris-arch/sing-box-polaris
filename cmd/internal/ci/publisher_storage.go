package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
)

const publisherScratchLimit = 4 << 30

type publisherStorage struct {
	root, audit string
	state       map[string]any
}

func withPublisherStorage(audit string, use func(*publisherStorage) error) (err error) {
	root, err := os.MkdirTemp(os.Getenv("RUNNER_TEMP"), "polaris-publisher-")
	if err != nil {
		return err
	}
	storage := &publisherStorage{root: root, audit: audit, state: map[string]any{"remoteWriteState": "none"}}
	defer func() {
		err = errors.Join(err, os.RemoveAll(root))
		if err != nil {
			message := err.Error()
			storage.record(map[string]any{"result": "failed", "error": message[:min(600, len(message))]})
		}
	}()
	return use(storage)
}

func (storage *publisherStorage) record(fields map[string]any) {
	maps.Copy(storage.state, fields)
	var data bytes.Buffer
	if err := writeJSON(&data, storage.state); err != nil {
		fmt.Println("Unable to serialize publisher status:", err)
		return
	}
	fmt.Print("Publisher status: ", data.String())
	if err := os.WriteFile(filepath.Join(storage.audit, "storage-status.json"), data.Bytes(), 0o644); err != nil {
		fmt.Println("Unable to retain publisher status:", err)
	}
}

func (storage *publisherStorage) temporary(use func(*os.File) error) (err error) {
	file, err := os.CreateTemp(storage.root, "publisher-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close(), os.Remove(file.Name())) }()
	return use(file)
}

func publisherCreate(filename string, write func(io.Writer) error) error {
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	return errors.Join(write(file), file.Close())
}

func publisherCopy(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	return publisherCreate(destination, func(output io.Writer) error {
		_, err := io.Copy(output, input)
		return err
	})
}

func publisherSaveJSON(filename string, record any) error {
	return publisherCreate(filename, func(output io.Writer) error { return writeJSON(output, record) })
}

func (p *publisher) withArchive(metadata publisherArtifactMetadata, use func(*artifactZIP) error) error {
	if metadata.Size <= 0 {
		return fmt.Errorf("Actions artifact ZIP size required")
	}
	if !peerDigest.MatchString(metadata.Digest) {
		return fmt.Errorf("Actions artifact digest missing")
	}
	p.storage.state["artifactId"], p.storage.state["artifact"] = metadata.ID, metadata.Name
	for _, key := range []string{"member", "readAttempt", "readStatus", "readHeaders", "readBytes", "readError"} {
		delete(p.storage.state, key)
	}
	id := strconv.FormatInt(metadata.ID, 10)
	return p.storage.temporary(func(file *os.File) error {
		measured, err := readGitHubFile(p.ctx, publisherRepositoryPath+"/actions/artifacts/"+id+"/zip", file, metadata.Size,
			&p.reads, defaultReadLimits, func(fields map[string]any) {
				if fields["readError"] != "transport error" {
					p.storage.record(fields)
				}
			})
		if err != nil {
			return err
		}
		if measured.Bytes != metadata.Size {
			return fmt.Errorf("Actions artifact ZIP size differs")
		}
		if "sha256:"+measured.SHA256 != metadata.Digest {
			return fmt.Errorf("Actions artifact digest missing or mismatched")
		}
		archive, err := openArtifactZIP(file)
		if err != nil {
			return err
		}
		return use(archive)
	})
}

func publisherMember(archive *artifactZIP, member *zip.File, destination io.Writer, limit uint64, evidence any) (readResult, error) {
	if destination == nil {
		destination = io.Discard
	}
	var data bytes.Buffer
	if evidence != nil {
		if member.UncompressedSize64 > limit {
			return readResult{}, fmt.Errorf("JSON evidence exceeds serialized budget")
		}
		destination = io.MultiWriter(destination, &data)
	}
	measured, err := archive.copyMember(member, destination)
	if err != nil {
		return readResult{}, err
	}
	if evidence != nil {
		if err := uniqueJSON(&data, evidence); err != nil {
			return readResult{}, err
		}
	}
	return measured, nil
}

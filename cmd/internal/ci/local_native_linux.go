package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	localNativeTarget = "linux/amd64"
	localNativeSelect = "polaris-local-development-selection-v1"
)

type localNativeSource struct {
	Commit string `json:"commit"`
	Tree   string `json:"tree"`
}

type localNativeRecipe struct {
	Schema         string            `json:"schema"`
	CoreSource     localNativeSource `json:"coreSource"`
	ProducerSource localNativeSource `json:"producerSource"`
	Target         string            `json:"target"`
	GoVersion      string            `json:"goVersion"`
	Tags           []string          `json:"tags"`
	Version        string            `json:"version"`
	Sidecar        struct {
		Bytes   int64  `json:"bytes"`
		SHA256  string `json:"sha256"`
		Version string `json:"version"`
	} `json:"sidecar"`
}

// The App admits the recipe and both source trees before it calls this command.
func localNative(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "collect" && args[0] != "verify") {
		return fmt.Errorf("expected local-native collect or verify")
	}
	flags := flag.NewFlagSet("local-native "+args[0], flag.ContinueOnError)
	recipePath := flags.String("recipe", "", "reviewed local source recipe")
	expectedRecipe := flags.String("recipe-sha256", "", "SHA-256 of the admitted recipe bytes")
	slot := flags.String("output", "", "local selection directory")
	coreSource := flags.String("core-source", "", "reviewed Core checkout")
	core := flags.String("core", "", "new Core compiler output")
	sidecar := flags.String("sidecar", "", "pinned Cronet library")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	raw, err := os.ReadFile(*recipePath)
	if err != nil {
		return err
	}
	if sha256Hex(raw) != *expectedRecipe {
		return fmt.Errorf("local compiler recipe SHA-256 differs from admitted bytes")
	}
	var recipe localNativeRecipe
	if err := uniqueJSON(bytes.NewReader(raw), &recipe); err != nil {
		return err
	}
	if recipe.Schema != "polaris-local-development-source-v1" || recipe.Target != localNativeTarget || recipe.GoVersion != runtime.Version() {
		return fmt.Errorf("local compiler recipe schema, target or Go version differs")
	}
	if args[0] == "verify" {
		if err := verifyLocalNative(*slot, recipe); err != nil {
			return err
		}
		return writeJSON(os.Stdout, map[string]any{"schema": localNativeSelect, "verified": true})
	}
	return collectLocalNative(ctx, *coreSource, *core, *sidecar, *slot, *expectedRecipe, recipe)
}

func localNativeMember(name string, raw []byte) map[string]any {
	return map[string]any{"member": name, "bytes": json.Number(fmt.Sprint(len(raw))), "sha256": sha256Hex(raw)}
}

func localNativeObservedBuild(path string, data []byte, recipe localNativeRecipe) (string, map[string]any, error) {
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return "", nil, err
	}
	version, raw, graph := describeNativeBuildInfo(path, info)
	if version != recipe.GoVersion || graph.Settings["vcs.revision"] != recipe.CoreSource.Commit ||
		graph.Settings["vcs.modified"] != "false" || graph.Settings["GOOS"]+"/"+graph.Settings["GOARCH"] != recipe.Target ||
		graph.Settings["CGO_ENABLED"] != "0" ||
		!maps.Equal(nativeTagSet(graph.Settings["-tags"]), nativeTagSet(strings.Join(recipe.Tags, ","))) {
		return "", nil, fmt.Errorf("actual local Core build settings differ")
	}
	encoded, err := json.Marshal(graph)
	if err != nil {
		return "", nil, err
	}
	var observed map[string]any
	return raw, observed, uniqueJSON(bytes.NewReader(encoded), &observed)
}

func collectLocalNative(ctx context.Context, coreSource, coreOutput, sidecar, slot, recipeHash string, recipe localNativeRecipe) error {
	producer, err := os.Getwd()
	if err != nil {
		return err
	}
	library, err := os.ReadFile(sidecar)
	if err != nil {
		return err
	}
	libraryPin := localNativeMember("libcronet.so", library)
	if int64(len(library)) != recipe.Sidecar.Bytes || libraryPin["sha256"] != recipe.Sidecar.SHA256 {
		return fmt.Errorf("sidecar bytes are not the compiled known input")
	}
	linker, err := os.ReadFile(filepath.Join(coreSource, "release/LDFLAGS"))
	if err != nil {
		return err
	}
	if err := os.Mkdir(slot, 0o700); err != nil {
		return err
	}
	localCore := filepath.Join(slot, "sing-box")
	command := []string{
		"go", "build", "-mod=readonly", "-buildvcs=true", "-trimpath", "-p=1", "-tags=" + strings.Join(recipe.Tags, ","),
		"-ldflags=-s -w " + strings.TrimSpace(string(linker)) + " -X github.com/sagernet/sing-box/constant.Version=" +
			recipe.Version + " -X github.com/sagernet/sing-box/constant.SourceRevision=" + recipe.CoreSource.Commit,
		"-o", localCore, "./cmd/sing-box",
	}
	fmt.Fprintf(os.Stderr, "LOCAL_CORE_BUILD %s\n", strings.Join(command, " "))
	buildContext, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	stdout, stderr, status, err := sourceCommandOutput(buildContext, coreSource, nil, 2<<20, command...)
	if err != nil || status == nil || *status != 0 {
		return fmt.Errorf("local Core compiler failed: %v\n%s%s", err, stdout, stderr)
	}
	data, err := os.ReadFile(localCore)
	if err != nil {
		return err
	}
	raw, graph, err := localNativeObservedBuild(localCore, data, recipe)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(slot, "libcronet.so"), library, 0o600); err != nil {
		return err
	}
	// The App requires the archive, proof and policy keys but reads none of them.
	row := map[string]any{
		"version": recipe.Version, "target": recipe.Target, "sourceCommit": recipe.CoreSource.Commit, "sourceTree": recipe.CoreSource.Tree,
		"goVersion": recipe.GoVersion, "tags": strings.Join(recipe.Tags, ","), "buildGraph": graph, "rawBuildInfo": raw,
		"variant": map[string]any{"linkage": "shared-purego", "libc": "", "goarm": "", "gomips": "", "go386": "", "legacy": false},
		"archive": map[string]any{}, "core": localNativeMember("sing-box", data), "sidecar": libraryPin,
	}
	var execution nativeSmokeExecution
	if err := prepareNativeSmoke(localCore, row, map[string][]byte{"sing-box": data, "libcronet.so": library}, &execution); err != nil {
		return err
	}
	err = observeNativeSmokeRuntime(ctx, coreSource, localCore, recipe.Sidecar.Version, row, execution)
	if err := errors.Join(err, execution.close()); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(slot, "inputs.json"), map[string]any{
		"schema": "polaris-local-development-inputs-v1", "coreSourceRoot": coreSource, "producerSourceRoot": producer,
	}); err != nil {
		return err
	}
	if err := os.WriteFile(coreOutput, data, 0o700); err != nil {
		return err
	}
	return writeJSON(os.Stdout, map[string]any{
		"schema": localNativeSelect, "configurationSha256": recipeHash, "row": row, "proof": map[string]any{}, "policy": map[string]any{},
		"context": map[string]any{
			"schema": "polaris-local-development-execution-context-v1", "coreSource": recipe.CoreSource, "producerSource": recipe.ProducerSource,
			"host": map[string]any{"os": "linux", "arch": "amd64"},
		},
	})
}

func verifyLocalNative(slot string, recipe localNativeRecipe) error {
	var selection struct{ Row map[string]any }
	if err := publisherReadJSON(filepath.Join(slot, "selection.json"), &selection); err != nil {
		return err
	}
	core := filepath.Join(slot, "sing-box")
	data, err := os.ReadFile(core)
	if err != nil {
		return err
	}
	library, err := os.ReadFile(filepath.Join(slot, "libcronet.so"))
	if err != nil {
		return err
	}
	if !nativeFieldsMatch(selection.Row, map[string]any{"core": localNativeMember("sing-box", data), "sidecar": localNativeMember("libcronet.so", library)}) {
		return fmt.Errorf("final local member differs")
	}
	if _, _, err := localNativeObservedBuild(core, data, recipe); err != nil {
		return err
	}
	return validateNativeSmoke(selection.Row)
}

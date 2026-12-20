package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var sourceCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)

func sha256Hex(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func fileSHA256(filename string) (string, error) {
	input, err := os.Open(filename)
	if err != nil {
		return "", err
	}
	defer input.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, input); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func sourceGoEnvironment(parent context.Context, root string, env []string, keys ...string) ([]string, error) {
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	args := append([]string{"go", "env"}, keys...)
	output, _, code, err := sourceCommandOutput(ctx, root, env, 16384, args...)
	if err != nil {
		return nil, err
	}
	values := strings.Split(strings.TrimSpace(output), "\n")
	for index := range values {
		values[index] = strings.TrimSpace(values[index])
	}
	if code == nil || *code != 0 || len(values) != len(keys) {
		return nil, fmt.Errorf("source Go environment query failed")
	}
	return values, nil
}

func checkedRelative(name string) bool {
	return name != "" && utf8.ValidString(name) && !path.IsAbs(name) && path.Clean(name) == name &&
		name != ".." && !strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\\\x00\r\n")
}

func regularSource(root, name string) (string, error) {
	if !checkedRelative(name) {
		return "", fmt.Errorf("invalid owned source path: %s", name)
	}
	for current := name; current != "."; current = path.Dir(current) {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(current)))
		if err != nil || redirectedSource(info) || current == name && !info.Mode().IsRegular() {
			return "", fmt.Errorf("missing or unsafe owned source: %s", name)
		}
	}
	return filepath.Join(root, filepath.FromSlash(name)), nil
}

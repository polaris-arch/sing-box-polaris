package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

// openFileCount counts descriptors of this process that still refer to path.
// Windows refuses to delete such files, so a leak fails TempDir cleanup there.
func openFileCount(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && target == path {
			count++
		}
	}
	return count
}

//go:build !linux

package daemon

import "testing"

// openFileCount has no portable descriptor census here. On Windows a leaked
// handle still fails TempDir cleanup, which removes the directory afterwards.
func openFileCount(*testing.T, string) int {
	return 0
}

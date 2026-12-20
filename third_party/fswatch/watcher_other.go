//go:build !(darwin || dragonfly || freebsd || netbsd || openbsd)

package fswatch

import "io"

func newBackend(watcher *Watcher) (io.Closer, error) {
	return newNotifyBackend(watcher)
}

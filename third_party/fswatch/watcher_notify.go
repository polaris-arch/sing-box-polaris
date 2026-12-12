package fswatch

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/fsnotify/fsnotify"
)

type notifyBackend struct {
	watcher *Watcher
	notify  *fsnotify.Watcher
	roots   []string
	access  sync.Mutex
}

func newNotifyBackend(watcher *Watcher) (*notifyBackend, error) {
	notify, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, E.Cause(err, "fswatch: create fsnotify watcher")
	}
	b := &notifyBackend{
		watcher: watcher,
		notify:  notify,
	}
	err = b.watch()
	if err != nil {
		return nil, err
	}
	go b.loop()
	return b, nil
}

func (b *notifyBackend) watch() error {
	b.roots = b.watchRoots()
	if err := addWatchTargets(b.notify, b.roots); err != nil {
		return err
	}
	if err := addWatchDirectories(b.notify, b.watcher.watchDirectory); err != nil {
		return err
	}
	if b.watcher.watchDirect {
		return nil
	}
	for _, path := range b.watcher.watchPath {
		if err := watchDirectory(path, b.notify.Add); err != nil {
			return notifyStartFailure(b.notify, E.Cause(err, "fswatch: watch ", path))
		}
	}
	return nil
}

func (b *notifyBackend) watchRoots() []string {
	var roots []string
	if b.watcher.watchDirect {
		roots = b.watcher.watchPath
	} else {
		roots = common.Map(b.watcher.watchPath, filepath.Dir)
	}
	if len(b.watcher.watchDirectory) == 0 {
		return common.Uniq(roots)
	}
	// Keep the parent registered even when an explicit directory is absent.
	return common.Uniq(slices.Concat(roots, common.Map(b.watcher.watchDirectory, filepath.Dir)))
}

type notifyRegistration interface {
	Add(string) error
	Close() error
}

func addWatchTargets(notify notifyRegistration, targets []string) error {
	for _, target := range targets {
		if err := notify.Add(target); err != nil {
			return notifyStartFailure(notify, E.Cause(err, "fswatch: watch ", target))
		}
	}
	return nil
}

func addWatchDirectories(notify notifyRegistration, directories []string) error {
	for _, path := range directories {
		if err := notify.Add(path); err != nil && !os.IsNotExist(err) {
			return notifyStartFailure(notify, E.Cause(err, "fswatch: watch directory ", path))
		}
	}
	return nil
}

func notifyStartFailure(notify notifyRegistration, cause error) error {
	closeErr := notify.Close()
	if closeErr != nil {
		closeErr = E.Cause(closeErr, "fswatch: failed-start cleanup")
	}
	return failedStart(cause, closeErr)
}

func watchDirectory(path string, add func(string) error) error {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return nil
	}
	return add(path)
}

func (b *notifyBackend) add(path string) error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.watcher.isClosed() {
		return os.ErrClosed
	}
	return b.notify.Add(path)
}

func (b *notifyBackend) Close() error {
	b.access.Lock()
	defer b.access.Unlock()
	return b.notify.Close()
}

func (b *notifyBackend) loop() {
	for {
		select {
		case event, loaded := <-b.notify.Events:
			if !loaded {
				return
			}
			b.handleEvent(event)
		case err, loaded := <-b.notify.Errors:
			if !loaded {
				return
			}
			b.watcher.logger.Error("fswatch: ", err)
		}
	}
}

func (b *notifyBackend) handleEvent(event fsnotify.Event) {
	if b.watcher.handleDirectoryEvent(event, func(path string) {
		// Windows Add waits for the same native loop that delivers events.
		go b.watcher.reattachDirectory(path, b.add)
	}) {
		return
	}
	if slices.Contains(b.roots, event.Name) && event.Has(fsnotify.Rename|fsnotify.Remove) {
		b.watcher.logger.Error("fswatch: watcher removed: ", event.Name)
	} else if slices.Contains(b.watcher.watchPath, event.Name) && event.Has(fsnotify.Create|fsnotify.Write) {
		if event.Has(fsnotify.Create) && !b.watcher.watchDirect {
			name := event.Name
			go func() {
				err := watchDirectory(name, b.add)
				if err != nil && !b.watcher.isClosed() {
					b.watcher.logger.Error(E.Cause(err, "fswatch: watch ", name))
				}
			}()
		}
		b.watcher.scheduleCallback(event.Name)
	}
	directory := filepath.Dir(event.Name)
	if slices.Contains(b.watcher.watchPath, directory) && event.Has(fsnotify.Create|fsnotify.Write|fsnotify.Remove|fsnotify.Rename) {
		b.watcher.scheduleCallback(directory)
	}
}

// Only exact directory paths and their immediate children are relevant.
func (w *Watcher) matchesDirectoryEvent(event fsnotify.Event) bool {
	if !event.Has(fsnotify.Create | fsnotify.Write | fsnotify.Remove | fsnotify.Rename) {
		return false
	}
	path := filepath.Clean(event.Name)
	return slices.Contains(w.watchDirectory, path) || slices.Contains(w.watchDirectory, filepath.Dir(path))
}

func (w *Watcher) handleDirectoryEvent(event fsnotify.Event, reattach func(string)) bool {
	if !w.matchesDirectoryEvent(event) {
		return false
	}
	path := filepath.Clean(event.Name)
	if slices.Contains(w.watchDirectory, path) && event.Has(fsnotify.Create) {
		reattach(path)
	} else {
		w.scheduleCallback(path)
	}
	return true
}

func (w *Watcher) reattachDirectory(path string, add func(string) error) {
	if w.isClosed() {
		return
	}
	err := add(path)
	if err != nil && !os.IsNotExist(err) && !errors.Is(err, os.ErrClosed) && !w.isClosed() {
		w.logger.Error(E.Cause(err, "fswatch: rewatch directory ", path))
	}
	w.scheduleCallback(path)
}

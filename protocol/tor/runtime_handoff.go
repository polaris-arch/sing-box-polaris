package tor

import (
	"context"
	"errors"
	"os"
)

// A process whose configuration cannot overlap (RuntimeOverlapProblem) is
// replaced serially: the old process stops before the replacement starts. A
// failed replacement restores a new process under the original outbound, which
// keeps its proxy bridge, runtime fences and published resource.

// RuntimeSuspendProcess stops the process and joins its bootstrap, releasing
// the data directory lock and fixed listeners. Streams through it are closed.
func (t *Outbound) RuntimeSuspendProcess() error {
	t.processOwner.stop()
	var result []error
	if t.torInstance != nil {
		result = append(result, t.torInstance.InterruptControl())
	}
	<-t.ready.Load().done
	processErr := t.processOwner.closeAndWait()
	result = append(result, processErr)
	if processErr == nil && t.torInstance != nil && t.startConf.DataDir == "" && t.torInstance.DataDir != "" {
		result = append(result, os.RemoveAll(t.torInstance.DataDir))
	}
	return errors.Join(result...)
}

// RuntimeRestoreProcess starts a new process after the replacement has been
// closed. Bootstrap then continues in the background, as at original startup.
func (t *Outbound) RuntimeRestoreProcess() error {
	release, err := t.runtimeStarts.Acquire()
	if err != nil {
		return err
	}
	defer release()
	state := &runtimeBootstrap{done: make(chan struct{})}
	t.ready.Store(state)
	if err = t.startProcess(state); err != nil {
		state.err = err
		close(state.done)
	}
	return err
}

// RuntimeWaitBootstrap waits until the current process can carry streams.
func (t *Outbound) RuntimeWaitBootstrap(ctx context.Context) error {
	state := t.ready.Load()
	select {
	case <-state.done:
		return state.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *Outbound) RuntimeCloseAndWait() error {
	return t.runtimeCleanup()
}

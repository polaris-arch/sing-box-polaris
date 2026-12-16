package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func prepareNativeSmoke(core string, row map[string]any, members map[string][]byte, execution *nativeSmokeExecution) error {
	variant := row["variant"].(map[string]any)
	if row["target"] != "linux/amd64" || !nativeFieldsMatch(variant, map[string]any{"linkage": "shared-purego", "legacy": false, "libc": ""}) {
		return nil
	}
	corePin := row["core"].(map[string]any)
	sidecar := row["sidecar"].(map[string]any)
	if sidecar["member"] != "libcronet.so" {
		return fmt.Errorf("sealed execution requires the selected Linux sidecar")
	}
	executable, err := sealNativeSmokeMember(members[corePin["member"].(string)], 0o500)
	if err != nil {
		return err
	}
	library, err := sealNativeSmokeMember(members[sidecar["member"].(string)], 0o400)
	if err != nil {
		return errors.Join(err, executable.Close())
	}
	execution.close = func() error { return errors.Join(library.Close(), executable.Close()) }
	execution.command = func(ctx context.Context, args ...string) *exec.Cmd {
		// os/exec installs ExtraFiles at child FDs 3 and 4 before execve.
		command := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
		command.Dir = filepath.Dir(core)
		command.ExtraFiles = []*os.File{executable, library}
		command.Env = []string{"PATH=/bin:/usr/bin", "POLARIS_CRONET_LIBRARY_FD=4"}
		return command
	}
	return nil
}

func sealNativeSmokeMember(data []byte, mode os.FileMode) (_ *os.File, err error) {
	const seals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if len(data) == 0 || len(data) > 96<<20 {
		return nil, fmt.Errorf("sealed native member exceeds budget")
	}
	fd, err := unix.MemfdCreate("polaris-native-smoke", unix.MFD_ALLOW_SEALING|unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "polaris-native-smoke")
	defer func() {
		if err != nil {
			err = errors.Join(err, file.Close())
		}
	}()
	if _, err := file.Write(data); err != nil {
		return nil, err
	}
	if err := file.Chmod(mode); err != nil {
		return nil, err
	}
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		return nil, err
	}
	return file, nil
}

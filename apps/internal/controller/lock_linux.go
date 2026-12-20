//go:build linux

package controller

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func acquire(state string) (*os.File, error) {
	return lockFile(filepath.Join(state, "controller.lock"))
}

func lockFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("controller lock must be a regular file")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		file.Close()
		return nil, errors.New("Another setup is running")
	}
	return file, nil
}

func preserveOwner(file *os.File, reference string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Stat(reference)
	if err != nil {
		return err
	}
	owner := info.Sys().(*syscall.Stat_t)
	return file.Chown(int(owner.Uid), int(owner.Gid))
}

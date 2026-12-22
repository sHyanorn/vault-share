//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"
)

// lockDir locks the directory itself, so there is no lock file to delete by
// mistake or to back up. The lock ends when the file is closed and with the
// process, however that ends.
func lockDir(dir string) (*os.File, error) {
	d, err := os.Open(dir) // #nosec G304 -- the operator's data directory
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		_ = d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, os.NewSyscallError("flock", err)
	}
	return d, nil
}

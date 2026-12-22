//go:build !unix

package main

import (
	"errors"
	"os"
)

// lockDir has no lock to take on this platform.
func lockDir(string) (*os.File, error) {
	return nil, errors.ErrUnsupported
}

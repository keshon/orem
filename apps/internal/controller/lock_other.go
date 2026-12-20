//go:build !linux

package controller

import (
	"errors"
	"os"
)

func acquire(string) (*os.File, error) {
	return nil, errors.New("controller changes require Linux")
}

func lockFile(string) (*os.File, error) {
	return nil, errors.New("controller runtime requires Linux")
}

func preserveOwner(*os.File, string) error { return nil }

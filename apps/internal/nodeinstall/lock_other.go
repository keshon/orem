//go:build !linux

package nodeinstall

import (
	"errors"
	"os"
)

func lockInstallation(string) (*os.File, error) {
	return nil, errors.New("native node installation requires Linux")
}

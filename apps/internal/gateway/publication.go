package gateway

import (
	"os"
	"path/filepath"
)

func PublishCertificate(path string, pem []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".renew-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(pem)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

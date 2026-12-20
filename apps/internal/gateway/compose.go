package gateway

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PrepareCompose preserves the historical split signer and gateway layout used by Compose.
func PrepareCompose(root, host string, uid, gid int) error {
	if host == "" {
		return errors.New("set ENROLLMENT_GATEWAY_NAME")
	}
	signer := filepath.Join(root, "data", "relay-signer")
	gateway := filepath.Join(root, "data", "relay-gateway")
	peers := filepath.Join(root, ".state", "relay-enrollment")
	for _, dir := range []string{filepath.Join(root, "data", "relay-observations"), filepath.Join(root, "data", "relay-rotation")} {
		if err := privateDirectory(dir, uid, gid); err != nil {
			return err
		}
	}
	signerExists, err := directoryExists(signer)
	if err != nil {
		return err
	}
	gatewayExists, err := directoryExists(gateway)
	if err != nil {
		return err
	}
	if signerExists || gatewayExists {
		for _, path := range []string{filepath.Join(signer, "ca.pem"), filepath.Join(signer, "ca.key"), filepath.Join(gateway, "ca.pem"), filepath.Join(gateway, "gateway.pem"), filepath.Join(gateway, "gateway.key")} {
			info, err := os.Stat(path)
			if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				return fmt.Errorf("missing relay identity: %s", path)
			}
		}
		exists, err := directoryExists(peers)
		if err != nil {
			return err
		}
		if !exists {
			return errors.New("missing relay enrollment state")
		}
		return privateDirectory(filepath.Join(signer, "rotation"), uid, gid)
	}
	work, err := os.MkdirTemp(filepath.Join(root, "data"), ".relay-pki-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	identity := filepath.Join(work, "identity")
	if err = EnsureIdentity(identity, host); err != nil {
		return err
	}
	signerStage := filepath.Join(work, "signer")
	gatewayStage := filepath.Join(work, "gateway")
	for _, dir := range []string{signerStage, filepath.Join(signerStage, "rotation"), gatewayStage, peers} {
		if err = privateDirectory(dir, uid, gid); err != nil {
			return err
		}
	}
	bundle, err := os.ReadFile(filepath.Join(identity, "signer.pem"))
	if err != nil {
		return err
	}
	certificate, private := pem.Decode(bundle)
	if certificate == nil || len(private) == 0 {
		return errors.New("invalid generated CA bundle")
	}
	files := map[string][]byte{filepath.Join(signerStage, "ca.pem"): pem.EncodeToMemory(certificate), filepath.Join(signerStage, "ca.key"): private, filepath.Join(gatewayStage, "ca.pem"): pem.EncodeToMemory(certificate)}
	for _, name := range []string{"gateway.pem", "gateway.key"} {
		data, readErr := os.ReadFile(filepath.Join(identity, name))
		if readErr != nil {
			return readErr
		}
		files[filepath.Join(gatewayStage, name)] = data
	}
	for path, data := range files {
		if err = os.WriteFile(path, data, 0600); err != nil {
			return err
		}
		if err = os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	if err = os.Rename(signerStage, signer); err != nil {
		return err
	}
	if err = os.Rename(gatewayStage, gateway); err != nil {
		// The signer was just installed by this operation; put it back in staging for cleanup.
		return errors.Join(err, os.Rename(signer, signerStage))
	}
	return nil
}

func directoryExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s must be a directory", path)
	}
	return true, nil
}

func privateDirectory(path string, uid, gid int) error {
	exists, err := directoryExists(path)
	if err != nil || exists {
		return err
	}
	if err = os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return os.Chown(path, uid, gid)
}

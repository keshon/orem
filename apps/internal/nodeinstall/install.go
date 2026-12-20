// Package nodeinstall installs and starts the native node agent on a Linux host.
package nodeinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
)

const Base = "/opt/orem/nodes"

func Install(ctx context.Context, input io.Reader) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("node installation requires root on Linux")
	}
	var registration nodes.Registration
	decoder := json.NewDecoder(io.LimitReader(input, 8192))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&registration)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid node registration document")
	}
	err = registration.Validate()
	if err != nil {
		return err
	}
	for _, tool := range []string{"ip", "systemctl"} {
		_, err = exec.LookPath(tool)
		if err != nil {
			return fmt.Errorf("required host tool %s is unavailable", tool)
		}
	}
	if _, err = exec.LookPath("wg"); err != nil {
		_, err = exec.LookPath("apt-get")
		if err != nil {
			return errors.New("install wireguard-tools on this host")
		}
		err = run(ctx, "apt-get", "install", "-y", "--no-install-recommends", "wireguard-tools")
		if err != nil {
			return err
		}
	}

	dir := filepath.Join(Base, registration.ID)
	err = secureDirectory(dir)
	if err != nil {
		return err
	}
	if registration.StateDir == "" {
		registration.StateDir = filepath.Join(dir, "state")
	}
	err = secureDirectory(registration.StateDir)
	if err != nil {
		return err
	}
	policyPath := filepath.Join(registration.StateDir, "node-policy.json")
	if _, err = os.Lstat(policyPath); err == nil {
		key, _ := hex.DecodeString(registration.PublicKey)
		_, err = nodepolicy.ReadVerified(policyPath, registration.ID, ed25519.PublicKey(key))
		if err != nil {
			return errors.New("state directory belongs to another node registration")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	config, err := json.Marshal(registration)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "registration.json")
	changed, err := preserveRegistration(path, config, registration)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	binary, err := os.ReadFile(executable)
	if err != nil {
		return err
	}
	binaryPath := filepath.Join(dir, "orem-node")
	err = preserve(binaryPath, binary)
	if err != nil {
		return err
	}
	err = os.Chmod(binaryPath, 0700)
	if err != nil {
		return err
	}
	unit := "orem-node-" + registration.ID + ".service"
	unitPath := filepath.Join("/etc/systemd/system", unit)
	body := fmt.Sprintf("[Unit]\nDescription=OREM node %s\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=simple\nExecStart=%s run -config %s\nRestart=always\nRestartSec=5\nUMask=0077\n[Install]\nWantedBy=multi-user.target\n", registration.ID, binaryPath, path)
	err = preserve(unitPath, []byte(body))
	if err != nil {
		return err
	}
	err = os.Chmod(unitPath, 0644)
	if err != nil {
		return err
	}
	err = run(ctx, "systemctl", "daemon-reload")
	if err != nil {
		return err
	}
	err = run(ctx, "systemctl", "enable", "--now", unit)
	if err != nil {
		return err
	}
	if changed {
		err = run(ctx, "systemctl", "restart", unit)
		if err != nil {
			return err
		}
	}
	return run(ctx, "systemctl", "is-active", unit)
}

func preserve(path string, data []byte) error {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("refusing to overwrite an unmanaged file")
		}
		old, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(old, data) {
			return fmt.Errorf("existing installation differs: %s", path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nodepolicy.WritePrivate(path, data)
}

func run(ctx context.Context, executable string, args ...string) error {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func secureDirectory(path string) error {
	current := string(os.PathSeparator)
	for _, component := range strings.Split(strings.TrimPrefix(filepath.Clean(path), current), current) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			err = os.Mkdir(current, 0700)
			if err != nil {
				return err
			}
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe node directory %s", current)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0022 != 0 {
		return errors.New("node state directory is writable by other users")
	}
	return nil
}

func preserveRegistration(path string, data []byte, registration nodes.Registration) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, preserve(path, data)
	}
	if err != nil || !info.Mode().IsRegular() {
		return false, errors.New("invalid existing registration file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if bytes.Equal(raw, data) {
		return false, nil
	}
	var old nodes.Registration
	err = json.Unmarshal(raw, &old)
	if err != nil {
		return false, err
	}
	old.Token = registration.Token
	if old != registration {
		return false, errors.New("existing registration differs")
	}
	_, err = os.Lstat(filepath.Join(registration.StateDir, "node-enrolled"))
	if !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("node already enrolled")
	}
	return true, nodepolicy.WritePrivate(path, data)
}

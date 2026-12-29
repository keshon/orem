// Package nodeinstall installs and starts the native node agent on a Linux host.
package nodeinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
)

const Base = "/opt/orem/nodes"

func Install(ctx context.Context, input io.Reader) (err error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("node installation requires root on Linux")
	}
	reg, err := readRegistration(input)
	if err != nil {
		return err
	}
	_, err = exec.LookPath("systemctl")
	if err != nil {
		return errors.New("node installation requires systemd")
	}
	_, ipErr := exec.LookPath("ip")
	_, wgErr := exec.LookPath("wg")
	if ipErr != nil || wgErr != nil {
		_, err = exec.LookPath("apt-get")
		if err != nil {
			return errors.New("install iproute2 and wireguard-tools on this host")
		}
		err = run(ctx, "apt-get", "update")
		if err != nil {
			return err
		}
		err = run(ctx, "apt-get", "install", "-y", "--no-install-recommends", "iproute2", "wireguard-tools")
		if err != nil {
			return err
		}
	}

	dir := filepath.Join(Base, reg.ID)
	var entry ingress.Config
	if reg.Ingress == "traefik" {
		entry, err = ingress.Discover(ctx)
		if err != nil {
			return err
		}
	}
	if reg.ExitHost != "" {
		_, err = os.Stat(filepath.Join(dir, "registration.json"))
		if errors.Is(err, os.ErrNotExist) {
			err = checkExitPorts(reg.GatewayPort, entry)
		}
		if err != nil {
			return err
		}
	}
	err = secureDirectory(dir)
	if err != nil {
		return err
	}
	lock, err := lockInstallation(dir)
	if err != nil {
		return fmt.Errorf("node installation is locked: %w", err)
	}
	defer lock.Close()
	if reg.StateDir == "" {
		reg.StateDir = filepath.Join(dir, "state")
	}
	err = secureDirectory(reg.StateDir)
	if err != nil {
		return err
	}
	policyPath := filepath.Join(reg.StateDir, "node-policy.json")
	if _, err = os.Lstat(policyPath); err == nil {
		key, _ := hex.DecodeString(reg.PublicKey)
		_, err = nodepolicy.ReadVerified(policyPath, reg.ID, ed25519.PublicKey(key))
		if err != nil {
			return errors.New("state directory belongs to another node registration")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := reg.CheckIdentity(); err != nil {
		return err
	}
	config, err := json.Marshal(reg)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "registration.json")
	changed, err := preserveRegistration(path, config, reg)
	if err != nil {
		return err
	}

	executable, err := os.Executable()
	if err != nil {
		return err
	}
	binaryPath := filepath.Join(dir, "orem-node")
	var ingressData []byte
	if reg.Ingress == "traefik" {
		ingressData, err = json.Marshal(entry)
		if err != nil {
			return err
		}
		if reg.GatewayName == "" {
			_, err = entry.Publish(reg)
			if err != nil {
				return err
			}
		}
	}

	unit := "orem-node-" + reg.ID + ".service"
	next, err := stageRelease(dir, executable, reg.ExitHost != "", ingressData)
	if err != nil {
		return err
	}
	previous, err := currentRelease(dir, reg.ExitHost != "", ingressData)
	if err != nil {
		return err
	}
	pending, err := pendingRelease(dir)
	if err != nil {
		return err
	}
	if pending.Next != "" {
		previous = pending.Previous
	}
	current, _ := os.Readlink(binaryPath)
	upgrade := current != next || pending.Next != ""
	if upgrade {
		journal := filepath.Join(dir, "release-pending.json")
		data, marshalErr := json.Marshal(releaseChange{Previous: previous, Next: next})
		if marshalErr != nil {
			return marshalErr
		}
		err = nodepolicy.WritePrivate(journal, data)
		if err != nil {
			return err
		}
		defer func() {
			err = finishRelease(journal, previous, err, func(target string) error {
				rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
				defer cancel()
				rollbackErr := switchRelease(dir, target)
				if rollbackErr == nil {
					rollbackErr = run(rollbackCtx, "systemctl", "restart", unit)
				}
				if rollbackErr == nil {
					rollbackErr = waitReady(rollbackCtx, reg, unit, entry)
				}
				return rollbackErr
			})
		}()
		err = switchRelease(dir, next)
		if err != nil {
			return err
		}
	}
	unitPath := filepath.Join("/etc/systemd/system", unit)
	body := fmt.Sprintf("[Unit]\nDescription=OREM node %s\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=simple\nExecStart=%s run -config %s\nRestart=always\nRestartSec=5\nUMask=0077\n[Install]\nWantedBy=multi-user.target\n", reg.ID, binaryPath, path)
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
	if changed || upgrade && previous != "" {
		err = run(ctx, "systemctl", "restart", unit)
		if err != nil {
			return err
		}
	}
	return waitReady(ctx, reg, unit, entry)
}

func waitReady(ctx context.Context, reg registration.Config, unit string, entry ingress.Config) error {
	err := waitNode(ctx, reg, unit)
	if err != nil {
		return err
	}
	return waitIngress(ctx, reg, entry)
}

func waitIngress(ctx context.Context, reg registration.Config, entry ingress.Config) error {
	if reg.ExitHost == "" {
		return nil
	}
	endpoint := "127.0.0.1:443"
	if reg.Ingress == "traefik" {
		endpoint = net.JoinHostPort(reg.ExitHost, "443")
		if reg.GatewayName != "" {
			err := waitExit(ctx, reg, entry.TLSAddress())
			if err != nil {
				return err
			}
			created, err := entry.Publish(reg)
			if err != nil {
				return err
			}
			err = waitExit(ctx, reg, endpoint)
			if err != nil {
				if created {
					return errors.Join(err, entry.Unpublish(reg))
				}
				return err
			}
			return nil
		}
	}
	return waitExit(ctx, reg, endpoint)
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

func preserveRegistration(path string, data []byte, reg registration.Config) (bool, error) {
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
	var old registration.Config
	err = json.Unmarshal(raw, &old)
	if err != nil {
		return false, err
	}
	if old == reg {
		return false, nil
	}
	old.Token = reg.Token
	if old != reg {
		return false, errors.New("existing registration differs")
	}
	_, err = os.Lstat(filepath.Join(reg.StateDir, "node-enrolled"))
	if !errors.Is(err, os.ErrNotExist) {
		return false, errors.New("node already enrolled")
	}
	return true, nodepolicy.WritePrivate(path, data)
}

func checkExitPorts(gateway uint16, entry ingress.Config) error {
	endpoints := []string{"127.0.0.1:8081", "127.0.0.1:8082", "127.0.0.1:1080", "127.0.0.1:9444", "127.0.0.1:9446", ":" + strconv.Itoa(int(gateway))}
	if entry.Bridge == "" {
		endpoints = append(endpoints, ":80", ":443")
	} else {
		endpoints = append(endpoints, entry.HTTPAddress(), entry.TLSAddress())
	}
	for _, endpoint := range endpoints {
		listener, err := net.Listen("tcp", endpoint)
		if err != nil {
			return fmt.Errorf("exit port %s unavailable: %w", endpoint, err)
		}
		listener.Close()
	}
	return nil
}

func waitExit(ctx context.Context, reg registration.Config, endpoint string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	key, _ := hex.DecodeString(reg.PublicKey)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		_, err := nodepolicy.ReadVerified(filepath.Join(reg.StateDir, "node-active.json"), reg.ID, ed25519.PublicKey(key))
		if err == nil {
			conn, err := (&tls.Dialer{Config: &tls.Config{ServerName: reg.ExitHost, MinVersion: tls.VersionTLS12}, NetDialer: &net.Dialer{Timeout: 2 * time.Second}}).DialContext(ctx, "tcp", endpoint)
			if err == nil {
				conn.Close()
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("exit has not applied its policy and obtained a trusted TLS certificate; inspect journalctl -u orem-node-" + reg.ID)
		case <-ticker.C:
		}
	}
}

func waitNode(ctx context.Context, reg registration.Config, unit string) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	key, _ := hex.DecodeString(reg.PublicKey)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		pid, err := exec.CommandContext(ctx, "systemctl", "show", "-p", "MainPID", "--value", unit).Output()
		if err == nil {
			ready, readErr := os.ReadFile(filepath.Join(reg.StateDir, "node-ready"))
			snapshot, policyErr := nodepolicy.ReadVerified(filepath.Join(reg.StateDir, "node-active.json"), reg.ID, ed25519.PublicKey(key))
			if readErr == nil && policyErr == nil && snapshot.Version > 0 && strings.TrimSpace(string(ready)) == fmt.Sprintf("%s:%d", strings.TrimSpace(string(pid)), snapshot.Version) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("node did not restore its signed policy; inspect journalctl -u " + unit)
		case <-ticker.C:
		}
	}
}

// B passes the installed document verbatim to the candidate. Keep it intact
// for rollback, but do not use the former Compose path to provision identity.
func readRegistration(input io.Reader) (registration.Config, error) {
	var doc struct {
		registration.Config
		OldRoot string `json:"legacyRoot"`
	}
	decoder := json.NewDecoder(io.LimitReader(input, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil || decoder.Decode(new(any)) != io.EOF || doc.OldRoot != "" && doc.GatewayName == "" {
		return registration.Config{}, errors.New("invalid node registration document")
	}
	return doc.Config, doc.Validate()
}

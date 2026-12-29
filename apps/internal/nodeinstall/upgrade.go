package nodeinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
)

func installedRegistration(id string) (nodes.Registration, []byte, error) {
	var registration nodes.Registration
	if !nodes.ValidID(id) {
		return registration, nil, errors.New("invalid installed node ID")
	}
	raw, err := os.ReadFile(filepath.Join(Base, id, "registration.json"))
	if err != nil {
		return registration, nil, err
	}
	err = json.Unmarshal(raw, &registration)
	if err != nil || registration.ID != id {
		return registration, nil, errors.New("invalid installed registration")
	}
	return registration, raw, registration.Validate()
}

// Upgrade pulls the pinned release and runs its installer with the original registration.
func Upgrade(ctx context.Context, id, version, digest string) error {
	if os.Geteuid() != 0 {
		return errors.New("upgrade requires root")
	}
	if !nodepolicy.ValidVersion(version) || digest != "" && !nodepolicy.ValidDigest(digest) {
		return errors.New("use a full commit SHA and optional SHA-256 image digest")
	}
	registration, raw, err := installedRegistration(id)
	if err != nil {
		return err
	}
	dir := filepath.Join(Base, id)
	err = secureDirectory(filepath.Join(dir, "upgrades"))
	if err != nil {
		return err
	}
	lock, err := lockInstallation(filepath.Join(dir, "upgrades"))
	if err != nil {
		return err
	}
	defer lock.Close()
	image := nodepolicy.NodeRepository(registration.UpgradeRepository) + ":" + version
	if digest != "" {
		image = nodepolicy.NodeRepository(registration.UpgradeRepository) + "@" + digest
	}
	err = run(ctx, "docker", "pull", image)
	if err != nil {
		return err
	}

	// Resolve tags to an immutable local image ID before extracting assets.
	output, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", image).Output()
	if err != nil {
		return err
	}
	image = strings.TrimSpace(string(output))
	if !nodepolicy.ValidDigest(image) {
		return errors.New("invalid pulled image identity")
	}
	scratch, err := os.MkdirTemp(dir, ".upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	binary := filepath.Join(scratch, "node")
	err = extract(ctx, image, "/usr/local/bin/route-relay", binary)
	if err != nil {
		return err
	}
	err = os.Chmod(binary, 0700)
	if err != nil {
		return err
	}
	output, err = exec.CommandContext(ctx, binary, "version").Output()
	if err != nil || strings.TrimSpace(string(output)) != version {
		return errors.New("release binary does not match requested version")
	}
	key, err := hex.DecodeString(registration.PublicKey)
	if err != nil {
		return err
	}
	active, err := nodepolicy.ReadVerified(filepath.Join(registration.StateDir, "node-active.json"), registration.ID, ed25519.PublicKey(key))
	if err != nil {
		return err
	}
	assets, err := releaseAssets(ctx, binary, active)
	if err != nil {
		return err
	}
	if registration.ExitHost != "" {
		for _, name := range assets {
			err = extract(ctx, image, "/usr/local/share/orem/"+name, filepath.Join(scratch, name))
			if err != nil {
				return err
			}
		}
	}
	cmd := exec.CommandContext(context.WithoutCancel(ctx), binary, "install")
	cmd.Stdin = strings.NewReader(string(raw))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// A transition agent must extract the candidate's assets, including when
// rolling back to a release that predates the two-protocol layout.
func releaseAssets(ctx context.Context, binary string, active nodepolicy.Snapshot) ([]string, error) {
	output, err := exec.CommandContext(ctx, binary, "capabilities").Output()
	if err != nil {
		return nil, fmt.Errorf("read release capabilities: %w", err)
	}
	features := strings.Fields(string(output))
	if active.OptionalLinks && (!slices.Contains(features, nodepolicy.MTLSCapability) || !slices.Contains(features, nodepolicy.TCPPeerCapability)) {
		return nil, errors.New("release is incompatible with the active mTLS policy; the running release was left unchanged")
	}

	assets := slices.Clone(exitAssets)
	if slices.Contains(features, "naive-hysteria-v1") {
		for _, engine := range active.Engines {
			if engine.RealityPort != 0 || engine.TrojanPort != 0 {
				return nil, errors.New("disable REALITY and Trojan and wait for policy acknowledgement before upgrading")
			}
		}
		for _, forward := range active.Forwards {
			if !forward.UDP {
				return nil, errors.New("wait for removal of additional TCP listeners before upgrading")
			}
		}
		return slices.DeleteFunc(assets, func(name string) bool { return name == "orem-xray" }), nil
	}
	if !slices.Contains(assets, "orem-xray") {
		assets = append(assets, "orem-xray")
	}
	return assets, nil
}

func extract(ctx context.Context, image, source, target string) error {
	file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", image, source)
	cmd.Stdout, cmd.Stderr = file, os.Stderr
	return cmd.Run()
}

// ScheduleUpgrade starts a separate systemd service so restarting the agent cannot kill the installer.
func ScheduleUpgrade(ctx context.Context, registration nodes.Registration, softwareVersion string, upgrade nodepolicy.Upgrade) error {
	if !upgrade.Valid() {
		return errors.New("invalid signed upgrade")
	}
	if nodepolicy.NodeRepository(upgrade.Repository) != nodepolicy.NodeRepository(registration.UpgradeRepository) {
		return publishUpgradeResult(registration, upgrade, "failed")
	}
	receipt := savedUpgradeResult(registration, upgrade)
	if receipt != "" {
		if receipt == "ok" && softwareVersion != upgrade.Version {
			receipt = "failed"
		}
		return publishUpgradeResult(registration, upgrade, receipt)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	unit := "orem-upgrade-" + registration.ID
	activeErr := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run()
	if activeErr == nil {
		return nil
	}
	// A fixed unit serializes duplicate polls until the worker exits.
	args := []string{"--collect", "--unit", unit, executable, "upgrade-worker", registration.ID, upgrade.ID, upgrade.Version, upgrade.Digest}
	if upgrade.Repository != "" {
		args = append(args, upgrade.Repository)
	}
	return run(ctx, "systemd-run", args...)
}

func UpgradeStatus(registration nodes.Registration) string {
	raw, err := os.ReadFile(filepath.Join(registration.StateDir, "upgrade-result"))
	if err != nil || len(raw) > 64 {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func UpgradeWorker(id string, upgrade nodepolicy.Upgrade) error {
	if !upgrade.Valid() {
		return errors.New("invalid upgrade request")
	}
	registration, _, err := installedRegistration(id)
	if err != nil {
		return err
	}
	if nodepolicy.NodeRepository(upgrade.Repository) != nodepolicy.NodeRepository(registration.UpgradeRepository) {
		return errors.New("upgrade repository is not trusted")
	}
	if savedUpgradeResult(registration, upgrade) != "" {
		return nil
	}
	key, err := hex.DecodeString(registration.PublicKey)
	if err != nil {
		return err
	}
	snapshot, err := nodepolicy.ReadVerified(filepath.Join(registration.StateDir, "node-active.json"), registration.ID, ed25519.PublicKey(key))
	if err != nil || snapshot.Upgrade == nil || *snapshot.Upgrade != upgrade {
		return errors.New("upgrade is no longer authorized by the committed policy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	err = Upgrade(ctx, id, upgrade.Version, upgrade.Digest)
	result := "ok"
	if err != nil {
		result = "failed"
	}
	receiptDir := filepath.Join(registration.StateDir, "upgrade-results")
	saveErr := secureDirectory(receiptDir)
	if saveErr == nil {
		saveErr = nodepolicy.WritePrivate(filepath.Join(receiptDir, upgrade.ID), []byte(result))
	}
	if saveErr == nil {
		saveErr = publishUpgradeResult(registration, upgrade, result)
	}
	return errors.Join(err, saveErr)
}

func savedUpgradeResult(registration nodes.Registration, upgrade nodepolicy.Upgrade) string {
	raw, err := os.ReadFile(filepath.Join(registration.StateDir, "upgrade-results", upgrade.ID))
	if err != nil {
		return ""
	}
	result := string(raw)
	if result == "ok" || result == "failed" {
		return result
	}
	return ""
}

func publishUpgradeResult(registration nodes.Registration, upgrade nodepolicy.Upgrade, result string) error {
	receipt := fmt.Sprintf("%s:%s", upgrade.ID, result)
	if UpgradeStatus(registration) == receipt {
		return nil
	}
	return nodepolicy.WritePrivate(filepath.Join(registration.StateDir, "upgrade-result"), []byte(receipt+"\n"))
}

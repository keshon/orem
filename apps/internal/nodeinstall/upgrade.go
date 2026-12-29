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
	"github.com/keshon/orem/apps/internal/registration"
)

func installedRegistration(id string) (registration.Config, []byte, error) {
	var reg registration.Config
	if !registration.ValidID(id) {
		return reg, nil, errors.New("invalid installed node ID")
	}
	raw, err := os.ReadFile(filepath.Join(Base, id, "registration.json"))
	if err != nil {
		return reg, nil, err
	}
	err = json.Unmarshal(raw, &reg)
	if err != nil || reg.ID != id {
		return reg, nil, errors.New("invalid installed registration")
	}
	return reg, raw, reg.Validate()
}

// Upgrade pulls the pinned release and runs its installer with the original registration.
func Upgrade(ctx context.Context, id, version, digest string) error {
	if os.Geteuid() != 0 {
		return errors.New("upgrade requires root")
	}
	if !nodepolicy.ValidVersion(version) || digest != "" && !nodepolicy.ValidDigest(digest) {
		return errors.New("use a full commit SHA and optional SHA-256 image digest")
	}
	reg, raw, err := installedRegistration(id)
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
	image := nodepolicy.NodeRepository(reg.UpgradeRepository) + ":" + version
	if digest != "" {
		image = nodepolicy.NodeRepository(reg.UpgradeRepository) + "@" + digest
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
	key, err := hex.DecodeString(reg.PublicKey)
	if err != nil {
		return err
	}
	active, err := nodepolicy.ReadVerified(filepath.Join(reg.StateDir, "node-active.json"), reg.ID, ed25519.PublicKey(key))
	if err != nil {
		return err
	}
	assets, err := releaseAssets(ctx, binary, active)
	if err != nil {
		return err
	}
	if reg.ExitHost != "" {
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

	assets := registration.ExitAssets()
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
		return assets, nil
	}
	return append(assets, "orem-xray"), nil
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
func ScheduleUpgrade(ctx context.Context, reg registration.Config, softwareVersion string, upgrade nodepolicy.Upgrade) error {
	if !upgrade.Valid() {
		return errors.New("invalid signed upgrade")
	}
	if nodepolicy.NodeRepository(upgrade.Repository) != nodepolicy.NodeRepository(reg.UpgradeRepository) {
		return publishUpgradeResult(reg, upgrade, "failed")
	}
	receipt := savedUpgradeResult(reg, upgrade)
	if receipt != "" {
		if receipt == "ok" && softwareVersion != upgrade.Version {
			receipt = "failed"
		}
		return publishUpgradeResult(reg, upgrade, receipt)
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	unit := "orem-upgrade-" + reg.ID
	activeErr := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run()
	if activeErr == nil {
		return nil
	}
	// A fixed unit serializes duplicate polls until the worker exits.
	args := []string{"--collect", "--unit", unit, executable, "upgrade-worker", reg.ID, upgrade.ID, upgrade.Version, upgrade.Digest}
	if upgrade.Repository != "" {
		args = append(args, upgrade.Repository)
	}
	return run(ctx, "systemd-run", args...)
}

func UpgradeStatus(reg registration.Config) string {
	raw, err := os.ReadFile(filepath.Join(reg.StateDir, "upgrade-result"))
	if err != nil || len(raw) > 64 {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func UpgradeWorker(id string, upgrade nodepolicy.Upgrade) error {
	if !upgrade.Valid() {
		return errors.New("invalid upgrade request")
	}
	reg, _, err := installedRegistration(id)
	if err != nil {
		return err
	}
	if nodepolicy.NodeRepository(upgrade.Repository) != nodepolicy.NodeRepository(reg.UpgradeRepository) {
		return errors.New("upgrade repository is not trusted")
	}
	if savedUpgradeResult(reg, upgrade) != "" {
		return nil
	}
	key, err := hex.DecodeString(reg.PublicKey)
	if err != nil {
		return err
	}
	snapshot, err := nodepolicy.ReadVerified(filepath.Join(reg.StateDir, "node-active.json"), reg.ID, ed25519.PublicKey(key))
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
	receiptDir := filepath.Join(reg.StateDir, "upgrade-results")
	saveErr := secureDirectory(receiptDir)
	if saveErr == nil {
		saveErr = nodepolicy.WritePrivate(filepath.Join(receiptDir, upgrade.ID), []byte(result))
	}
	if saveErr == nil {
		saveErr = publishUpgradeResult(reg, upgrade, result)
	}
	return errors.Join(err, saveErr)
}

func savedUpgradeResult(reg registration.Config, upgrade nodepolicy.Upgrade) string {
	raw, err := os.ReadFile(filepath.Join(reg.StateDir, "upgrade-results", upgrade.ID))
	if err != nil {
		return ""
	}
	result := string(raw)
	if result == "ok" || result == "failed" {
		return result
	}
	return ""
}

func publishUpgradeResult(reg registration.Config, upgrade nodepolicy.Upgrade, result string) error {
	receipt := fmt.Sprintf("%s:%s", upgrade.ID, result)
	if UpgradeStatus(reg) == receipt {
		return nil
	}
	return nodepolicy.WritePrivate(filepath.Join(reg.StateDir, "upgrade-result"), []byte(receipt+"\n"))
}

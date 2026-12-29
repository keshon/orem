package nodeinstall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
)

type releaseChange struct {
	Previous string `json:"previous"`
	Next     string `json:"next"`
}

// stageRelease copies a complete immutable release before switching the service.
func stageRelease(dir, binary string, exit bool, ingress []byte) (string, error) {
	releases := filepath.Join(dir, "releases")
	err := secureDirectory(releases)
	if err != nil {
		return "", err
	}
	work, err := os.MkdirTemp(releases, ".stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	files := []string{"orem-node"}
	if exit {
		files = append(files, registration.ExitAssets()...)
	}
	if ingress != nil {
		files = append(files, "ingress.json")
	}
	slices.Sort(files)
	hash := sha256.New()
	for _, name := range files {
		var data []byte
		switch name {
		case "orem-node":
			data, err = os.ReadFile(binary)
		case "ingress.json":
			data = ingress
		default:
			data, err = os.ReadFile(filepath.Join(filepath.Dir(binary), name))
		}
		if err != nil {
			return "", fmt.Errorf("read release file %s: %w", name, err)
		}
		fmt.Fprintf(hash, "%s\x00%d\x00", name, len(data))
		hash.Write(data)
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "orem-") {
			mode = 0700
		}
		path := filepath.Join(work, name)
		err = nodepolicy.WritePrivate(path, data)
		if err == nil {
			err = os.Chmod(path, mode)
		}
		if err != nil {
			return "", err
		}
	}
	version := hex.EncodeToString(hash.Sum(nil))
	target := filepath.Join(releases, version)
	err = os.Rename(work, target)
	if err != nil {
		// A retry may have already staged the same release. Verify all bytes.
		info, statErr := os.Lstat(target)
		if statErr != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return "", err
		}
		for _, name := range files {
			data, readErr := os.ReadFile(filepath.Join(work, name))
			if readErr != nil {
				return "", readErr
			}
			readErr = preserve(filepath.Join(target, name), data)
			if readErr != nil {
				return "", readErr
			}
		}
	}
	return filepath.Join(target, "orem-node"), nil
}

func releasePath(dir, binary string) bool {
	release := filepath.Dir(binary)
	version := filepath.Base(release)
	_, err := hex.DecodeString(version)
	return err == nil && len(version) == 64 && filepath.Dir(release) == filepath.Join(dir, "releases") && filepath.Base(binary) == "orem-node"
}

func currentRelease(dir string, exit bool, ingress []byte) (string, error) {
	path := filepath.Join(dir, "orem-node")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode().IsRegular() {
		if ingress != nil {
			ingress, err = os.ReadFile(filepath.Join(dir, "ingress.json"))
			if err != nil {
				return "", err
			}
		}
		return stageRelease(dir, path, exit, ingress)
	}
	target, err := os.Readlink(path)
	if err != nil || !releasePath(dir, target) {
		return "", errors.New("existing node executable is not an owned release")
	}
	return target, nil
}

// AssetDirectory locates the release that owns the running executable. Legacy
// native installations keep their assets beside the registration file.
func AssetDirectory(config, executable string) string {
	dir, err := filepath.Abs(filepath.Dir(config))
	if err != nil {
		return filepath.Dir(config)
	}
	if releasePath(dir, executable) {
		return filepath.Dir(executable)
	}
	return dir
}

func switchRelease(dir, target string) error {
	if !releasePath(dir, target) {
		return errors.New("invalid node release path")
	}
	info, err := os.Stat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0100 == 0 {
		return errors.New("node release executable unavailable")
	}
	work, err := os.MkdirTemp(dir, ".activate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	link := filepath.Join(work, "orem-node")
	err = os.Symlink(target, link)
	if err != nil {
		return err
	}
	err = os.Rename(link, filepath.Join(dir, "orem-node"))
	if err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func pendingRelease(dir string) (releaseChange, error) {
	var change releaseChange
	raw, err := os.ReadFile(filepath.Join(dir, "release-pending.json"))
	if errors.Is(err, os.ErrNotExist) {
		return change, nil
	}
	if err != nil {
		return change, err
	}
	err = json.Unmarshal(raw, &change)
	if err != nil || !releasePath(dir, change.Next) || change.Previous != "" && !releasePath(dir, change.Previous) {
		return releaseChange{}, errors.New("invalid pending node release")
	}
	return change, nil
}

// finishRelease preserves the activation journal until either the new release
// is ready or the previous release has been restarted successfully.
func finishRelease(journal, previous string, activationErr error, restore func(string) error) error {
	if activationErr == nil {
		// A pending journal would make the next upgrade use a stale rollback target.
		err := os.Remove(journal)
		if err == nil || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		activationErr = fmt.Errorf("finalize release: %w", err)
	}
	if previous == "" {
		return activationErr
	}
	rollbackErr := restore(previous)
	if rollbackErr == nil {
		rollbackErr = os.Remove(journal)
	}
	return errors.Join(activationErr, rollbackErr)
}

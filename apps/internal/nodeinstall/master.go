package nodeinstall

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
)

// importMasterState copies the existing issuer and peer identities before the
// native processes start. A retry never overwrites an installed identity.
func importMasterState(registration nodes.Registration) error {
	dest := filepath.Join(registration.StateDir, "exit")
	marker := filepath.Join(dest, "legacy-source")
	if raw, err := os.ReadFile(marker); err == nil {
		if string(raw) == registration.LegacyRoot {
			return nil
		}
		return errors.New("native exit was imported from a different stack")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return errors.New("native exit already has state")
	}
	root := registration.LegacyRoot
	work, err := os.MkdirTemp(registration.StateDir, ".legacy-master-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	pki := filepath.Join(work, "pki")
	err = os.Mkdir(pki, 0700)
	if err != nil {
		return err
	}
	signer := filepath.Join(root, "data", "relay-signer")
	gateway := filepath.Join(root, "data", "relay-gateway")
	pair, err := tls.LoadX509KeyPair(filepath.Join(gateway, "gateway.pem"), filepath.Join(gateway, "gateway.key"))
	if err != nil || pair.Leaf.VerifyHostname(registration.GatewayName) != nil {
		return errors.New("legacy relay gateway does not match the selected identity")
	}
	cert, err := os.ReadFile(filepath.Join(signer, "ca.pem"))
	if err != nil {
		return err
	}
	key, err := os.ReadFile(filepath.Join(signer, "ca.key"))
	if err != nil {
		return err
	}
	err = nodepolicy.WritePrivate(filepath.Join(pki, "signer.pem"), append(append(cert, '\n'), key...))
	if err != nil {
		return err
	}
	for _, name := range []string{"gateway.pem", "gateway.key", "ca.pem"} {
		err = copyStateFile(filepath.Join(gateway, name), filepath.Join(pki, name))
		if err != nil {
			return err
		}
	}
	active := filepath.Join(signer, "rotation", "active.pem")
	if _, err = os.Lstat(active); err == nil {
		err = copyStateFile(active, filepath.Join(pki, "active.pem"))
		if err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, tree := range []struct{ source, target string }{
		{filepath.Join(root, ".state", "relay-enrollment"), filepath.Join(work, "peers")},
		{filepath.Join(root, "data", "relay-observations"), filepath.Join(work, "observations")},
		{filepath.Join(root, "data", "relay-rotation"), filepath.Join(work, "rotation")},
	} {
		err = copyStateTree(tree.source, tree.target)
		if err != nil {
			return err
		}
	}
	if registration.TLSDir == "" {
		err = copyStateTree(filepath.Join(root, "data", "caddy", "caddy"), filepath.Join(work, "data", "caddy"))
		if err != nil {
			return err
		}
	}
	err = nodepolicy.WritePrivate(filepath.Join(work, "legacy-source"), []byte(root))
	if err != nil {
		return err
	}
	return os.Rename(work, dest)
}

func copyStateTree(source, target string) error {
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		destination := filepath.Join(target, relative)
		if entry.IsDir() {
			return os.MkdirAll(destination, 0700)
		}
		return copyStateFile(path, destination)
	})
}

func copyStateFile(source, target string) error {
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("legacy state file is missing or not regular: %s", source)
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(target, raw)
}

// RollbackMaster releases the native public ingress and gateway. The previous
// compose deployment can then reclaim its unchanged ports and state.
func RollbackMaster(ctx context.Context, config string) error {
	if os.Geteuid() != 0 {
		return errors.New("master rollback requires root")
	}
	raw, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	var registration nodes.Registration
	err = json.Unmarshal(raw, &registration)
	if err != nil {
		return err
	}
	err = registration.Validate()
	if err != nil || registration.LegacyRoot == "" || registration.Ingress != "traefik" || filepath.Clean(config) != filepath.Join(Base, registration.ID, "registration.json") {
		return errors.New("choose the installed legacy master registration")
	}
	executable, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(config), "orem-node"))
	if err != nil {
		return err
	}
	entry, err := ingress.Load(AssetDirectory(config, executable))
	if err != nil {
		return err
	}
	err = entry.Unpublish(registration)
	if err != nil {
		return err
	}
	return run(ctx, "systemctl", "disable", "--now", "orem-node-"+registration.ID+".service")
}

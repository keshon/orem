package profiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keshon/orem/apps/internal/stackstate"
)

// Export maintains private, backward-compatible client files and removes only generated files.
func Export(root string, c stackstate.Catalog, accounts []stackstate.Account, appearance Appearance) error {
	err := privateDir(root)
	if err != nil {
		return err
	}
	enabled := make(map[string]bool)
	for _, account := range accounts {
		if !account.Enabled() {
			continue
		}
		enabled[account.Name] = true
		dir := filepath.Join(root, account.Name)
		err = privateDir(dir)
		if err != nil {
			return err
		}
		files, err := clientFiles(c, account, appearance)
		if err != nil {
			return err
		}
		err = writeFiles(dir, files)
		if err != nil {
			return err
		}
		if account.Name == "default" {
			err = writeFiles(root, files)
			if err != nil {
				return err
			}
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || enabled[entry.Name()] {
			continue
		}
		// Match the historical account directory naming rules.
		if !validExportName(entry.Name()) {
			continue
		}
		path := filepath.Join(root, entry.Name())
		err = writeFiles(path, nil)
		if err != nil {
			return err
		}
		_ = os.Remove(path) // Keep directories containing user-managed files.
	}
	if !enabled["default"] {
		return writeFiles(root, nil)
	}
	return nil
}

func validExportName(name string) bool {
	if len(name) > 32 || name == "" || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func clientFiles(c stackstate.Catalog, account stackstate.Account, appearance Appearance) (map[string]string, error) {
	links, err := ForAccount(c, account, "")
	if err != nil {
		return nil, err
	}
	appearance.Apply(c, links)
	files := make(map[string]string)
	for _, link := range links {
		name := "share-link-route-" + link.Route + ".txt"
		if link.Protocol != stackstate.Naive {
			files["share-link-protocol-"+string(link.Protocol)+"-"+link.Route+".txt"] = link.Link + "\n"
			continue
		}
		switch link.Route {
		case "direct":
			name = "share-link.txt"
			credential, err := account.CredentialFor(c.Direct(), stackstate.Naive)
			if err != nil {
				return nil, err
			}
			files["naive.json"] = fmt.Sprintf("{\n  \"listen\": \"socks://127.0.0.1:1080\",\n  \"proxy\": \"https://%s:%s@%s\"\n}\n", credential.Login, credential.Secret, c.Host)
		case "relay":
			name = "share-link-2hop.txt"
		}
		files[name] = link.Link + "\n"
	}
	return files, nil
}

func privateDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		err = os.Mkdir(dir, 0700)
		if err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("private client directory must not be a symlink")
	}
	return os.Chmod(dir, 0700)
}

func writeFiles(dir string, files map[string]string) error {
	for name, value := range files {
		err := writePrivate(filepath.Join(dir, name), value)
		if err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		generated := name == "naive.json" || name == "share-link.txt" || name == "share-link-2hop.txt" || (strings.HasPrefix(name, "share-link-route-") || strings.HasPrefix(name, "share-link-protocol-")) && strings.HasSuffix(name, ".txt")
		if _, keep := files[name]; !keep && generated && !entry.IsDir() {
			err = os.Remove(filepath.Join(dir, name))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func writePrivate(path, value string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".client-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(value)
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

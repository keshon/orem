package stackstate

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func randomHex(size int) (string, error) {
	raw := make([]byte, size)
	_, err := rand.Read(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func newAccount(name string) (Account, error) {
	login, err := randomHex(8)
	if err != nil {
		return Account{}, err
	}
	password, err := randomHex(32)
	if err != nil {
		return Account{}, err
	}
	return Account{Name: name, Login: "u" + login, Password: password, Status: "enabled", Created: time.Now().UTC().Format("2006-01-02"), FieldCount: 5}, nil
}

// ChangeAccounts computes the complete registry candidate under the caller's existing state lock.
func ChangeAccounts(accounts []Account, catalog Catalog, action, name string, args []string, routeAccess bool) ([]Account, error) {
	if !userName.MatchString(name) {
		return nil, errors.New("Use a name of 1-32 lowercase letters, digits, underscores or hyphens, starting with a letter")
	}
	result := slices.Clone(accounts)
	index := slices.IndexFunc(result, func(a Account) bool { return a.Name == name })
	if action == "add" {
		if index >= 0 {
			return nil, errors.New("User already exists: " + name)
		}
		a, err := newAccount(name)
		if err != nil {
			return nil, err
		}
		return append(result, a), nil
	}
	if index < 0 {
		return nil, errors.New("Unknown user: " + name)
	}
	a := &result[index]
	switch action {
	case "remove":
		if len(result) == 1 {
			return nil, errors.New("Cannot remove the last user")
		}
		result = slices.Delete(result, index, index+1)
	case "rename":
		if len(args) != 1 || !userName.MatchString(args[0]) {
			return nil, errors.New("Invalid new username")
		}
		if args[0] == name {
			return result, nil
		}
		if slices.ContainsFunc(result, func(a Account) bool { return a.Name == args[0] }) {
			return nil, errors.New("User already exists: " + args[0])
		}
		a.Name = args[0]
	case "enable", "disable":
		if a.Enabled() == (action == "enable") {
			return result, nil
		}
		a.Status = action + "d"
		a.FieldCount = max(a.FieldCount, 5)
	case "password-rotate":
		secret, err := randomHex(32)
		if err != nil {
			return nil, err
		}
		a.Password = secret
	case "routes":
		if len(args) == 1 && args[0] == "--all" {
			if a.FieldCount == 7 {
				a.Routes = ""
				a.FieldCount = 6
			}
			break
		}
		if !routeAccess {
			return nil, errors.New("Enable trusted route ingress before restricting access")
		}
		if len(args) == 0 {
			return nil, errors.New("Select at least one route")
		}
		seen := map[string]bool{}
		for _, id := range args {
			if _, exists := catalog.Route(id); !exists {
				return nil, errors.New("Unknown route: " + id)
			}
			if seen[id] {
				return nil, errors.New("Duplicate route: " + id)
			}
			seen[id] = true
		}
		if a.FieldCount == 3 {
			a.Status = "enabled"
		}
		a.Routes = strings.Join(args, ",")
		a.FieldCount = 7
	case "subscription", "subscription-rotate", "subscription-revoke":
		if action != "subscription-revoke" && !a.Enabled() {
			return nil, errors.New("User is disabled: " + name)
		}
		if action == "subscription" && a.Token != "" || action == "subscription-revoke" && a.Token == "" {
			return result, nil
		}
		token := ""
		if action != "subscription-revoke" {
			var err error
			token, err = randomHex(32)
			if err != nil {
				return nil, err
			}
		}
		if a.FieldCount == 3 {
			a.Status = "enabled"
		}
		a.Token = token
		a.FieldCount = max(a.FieldCount, 6)
	default:
		return nil, errors.New("unknown account operation")
	}
	if !slices.ContainsFunc(result, Account.Enabled) {
		return nil, errors.New("Keep at least one enabled user")
	}
	return result, nil
}

func Registry(accounts []Account) string {
	var out strings.Builder
	for _, a := range accounts {
		out.WriteString(a.Row())
		out.WriteByte('\n')
	}
	return out.String()
}

// PrepareAccounts migrates the old single-account credential file if no registry exists.
func PrepareAccounts(root string) error {
	state := filepath.Join(root, ".state")
	clients := filepath.Join(root, "clients")
	registry := filepath.Join(state, "users")
	legacy := filepath.Join(state, "credentials")
	auth := filepath.Join(state, "auth.caddy")
	for _, path := range []string{state, clients, registry, legacy, auth} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("Private paths must not be symlinks")
		}
	}
	for _, dir := range []string{state, clients} {
		err := os.MkdirAll(dir, 0700)
		if err != nil {
			return err
		}
		err = os.Chmod(dir, 0700)
		if err != nil {
			return err
		}
	}
	_, err := os.Stat(registry)
	if errors.Is(err, os.ErrNotExist) {
		var a Account
		old, err := os.ReadFile(legacy)
		if err == nil {
			fields := strings.Split(strings.TrimSuffix(string(old), "\n"), "\n")
			if len(fields) != 2 {
				return errors.New("Invalid legacy credentials")
			}
			a = Account{Name: "default", Login: fields[0], Password: fields[1], FieldCount: 3}
		} else if errors.Is(err, os.ErrNotExist) {
			_, err = os.Stat(auth)
			if err == nil {
				return errors.New("Authentication config exists without a user registry; restore from backup")
			}
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			a, err = newAccount("default")
			if err != nil {
				return err
			}
		} else {
			return err
		}
		data := Registry([]Account{a})
		_, err = ParseAccounts(data)
		if err != nil {
			return err
		}
		err = writeRegistry(registry, data)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, err = LoadAccounts(registry)
	if err != nil {
		return err
	}
	err = os.Chmod(registry, 0600)
	if err != nil {
		return err
	}
	err = os.Remove(legacy)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(clients)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := os.Stat(filepath.Join(clients, entry.Name()))
			if err == nil && target.IsDir() {
				return errors.New("Client directories must not be symlinks")
			}
		}
	}
	return nil
}

func writeRegistry(path, data string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(data)
	err = errors.Join(err, file.Close())
	if err != nil {
		return fmt.Errorf("writing registry: %w", err)
	}
	return os.Rename(file.Name(), path)
}

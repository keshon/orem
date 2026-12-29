// Package controller owns publication of account and route changes.
package controller

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type transaction struct {
	root, state string
	current     stackstate.Stack
	lock        *os.File
}

func begin(root string) (*transaction, error) {
	state := filepath.Join(root, ".state")
	info, err := os.Lstat(state)
	if err == nil && !info.IsDir() {
		return nil, errors.New("private controller state must be a directory")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	err = os.MkdirAll(state, 0700)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(filepath.Join(state, "lock")); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("Another setup is running (or remove a stale .state/lock after checking)")
	}
	lock, err := acquire(state)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			lock.Close()
		}
	}()
	err = stackstate.PrepareAccounts(root)
	if err != nil {
		return nil, err
	}
	current, err := stackstate.Read(root)
	if err != nil {
		return nil, err
	}
	t := &transaction{root: root, state: state, current: current, lock: lock}
	err = t.recoverExports()
	if err != nil {
		return nil, err
	}
	err = t.recoverOperations()
	if err != nil {
		return nil, err
	}
	ready = true
	return t, nil
}

func (t *transaction) recoverExports() error {
	path := filepath.Join(t.state, "publication-pending")
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	err = exportClients(t.root, t.current)
	if err != nil {
		return fmt.Errorf("Could not restore client files: %w", err)
	}
	return os.Remove(path)
}

func (t *transaction) publish(name, raw string, next stackstate.Stack, exports bool) error {
	path := filepath.Join(t.state, name)
	owner := filepath.Join(t.state, "users")
	if !exports {
		return writeState(path, raw, owner)
	}
	marker := filepath.Join(t.state, "publication-pending")
	err := writeState(marker, name, owner)
	if err != nil {
		return err
	}
	err = exportClients(t.root, next)
	if err == nil {
		err = writeState(path, raw, owner)
	}
	if err != nil {
		// Inspect the authoritative file after a failure, including a failure
		// during directory sync after the rename has already succeeded.
		current, readErr := stackstate.Read(t.root)
		if readErr != nil {
			return errors.Join(err, readErr)
		}
		t.current = current
		return errors.Join(err, t.recoverExports())
	}
	return os.Remove(marker)
}

func writeState(path, raw, owner string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".publication-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = preserveOwner(file, owner)
	if err == nil {
		_, err = file.WriteString(raw)
	}
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	err = os.Rename(file.Name(), path)
	if err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// User applies the same Go operation for the HTTP panel and host CLI.
func User(root, action, name string, args []string) (string, error) {
	t, err := begin(root)
	if err != nil {
		return "", err
	}
	defer t.lock.Close()
	return t.user(action, name, args, nil)
}

func (t *transaction) user(action, name string, args []string, receipt *Receipt) (string, error) {
	if action == "list" || action == "details" || action == "available-routes" || action == "link" || action == "routes" && len(args) == 0 {
		return readUser(t.root, t.current, action, name, args)
	}
	accounts, err := stackstate.ChangeAccounts(t.current.Accounts, t.current.Catalog, action, name, args, t.current.Catalog.RouteAccess)
	if err != nil {
		return "", err
	}
	raw := stackstate.Registry(accounts)
	if _, err = stackstate.ParseAccounts(raw); err != nil {
		return "", err
	}
	if receipt != nil {
		receipt.Expected = registryDigest(raw)
		if err := t.saveReceipt(*receipt); err != nil {
			return "", err
		}
	}
	exports := !strings.HasPrefix(action, "subscription")
	if raw != stackstate.Registry(t.current.Accounts) {
		if exports && action != "rename" {
			_, deployed := os.Stat(filepath.Join(t.state, "deployed-mode"))
			_, live := os.Stat(filepath.Join(t.state, "live-auth"))
			if deployed == nil && errors.Is(live, os.ErrNotExist) {
				return "", errors.New("Run sh ctl up once to activate live authorization before changing access")
			}
		}
		next := stackstate.Stack{Catalog: t.current.Catalog, Accounts: accounts}
		err = t.publish("users", raw, next, exports)
		if err != nil {
			return "", err
		}
	}
	if action == "subscription" || action == "subscription-rotate" {
		account, err := stackstate.FindAccount(accounts, name)
		if err != nil || !account.Enabled() || account.Token == "" {
			return "", errors.New("subscription not available")
		}
		return fmt.Sprintf("https://%s/subscriptions/%s\n", t.current.Catalog.Host, account.Token), nil
	}
	switch action {
	case "add":
		return fmt.Sprintf("Added %s. Private exports: clients/%s/\n", name, name), nil
	case "remove":
		return fmt.Sprintf("Removed %s and its generated client files.\n", name), nil
	case "rename":
		return fmt.Sprintf("Renamed %s to %s. Private exports: clients/%s/\n", name, args[0], args[0]), nil
	case "password-rotate":
		return fmt.Sprintf("Replaced password for %s. Refresh their profiles.\n", name), nil
	case "enable", "disable":
		return fmt.Sprintf("%s %sd.\n", name, action), nil
	}
	return "", nil
}

// Route publishes an already reviewed route change or returns its preview.
func Route(root, action string, args []string) (string, error) {
	t, err := begin(root)
	if err != nil {
		return "", err
	}
	defer t.lock.Close()
	raw, err := t.current.Catalog.Change(t.current.Accounts, action, args)
	if err != nil || action == "plan-reconnect" {
		return raw, err
	}
	catalog, err := t.current.Catalog.ParseCandidate(raw)
	if err != nil {
		return "", err
	}
	next := stackstate.Stack{Catalog: catalog, Accounts: t.current.Accounts}
	return "", t.publish("routes.conf", raw, next, action != "node-label" || len(args) != 2)
}

func readUser(root string, stack stackstate.Stack, action, name string, args []string) (string, error) {
	var output strings.Builder
	switch action {
	case "list":
		fmt.Fprintln(&output, "USER")
		for _, account := range stack.Accounts {
			fmt.Fprintln(&output, account.Name)
		}
	case "details":
		kind := "direct"
		if _, ok := stack.Catalog.Route("relay"); ok {
			kind = "relay"
		}
		includeRoutes := len(args) == 1 && args[0] == "--routes"
		if includeRoutes {
			access := "off"
			if stack.Catalog.RouteAccess {
				access = "on"
			}
			fmt.Fprintf(&output, "%s:%s\n", kind, access)
		} else {
			fmt.Fprintln(&output, kind)
		}
		for _, account := range stack.Accounts {
			status := "disabled"
			if account.Enabled() {
				status = "enabled"
			}
			fmt.Fprintf(&output, "%s:%s:%s", account.Name, status, account.Created)
			if includeRoutes {
				fmt.Fprint(&output, ":", account.Routes)
			}
			fmt.Fprintln(&output)
		}
	default:
		account, err := stackstate.FindAccount(stack.Accounts, name)
		if err != nil {
			return "", err
		}
		if action == "routes" {
			grants := account.Routes
			if grants == "" {
				grants = "--all"
			}
			return grants + "\n", nil
		}
		id := ""
		if len(args) == 1 {
			id = args[0]
		}
		links, err := profiles.ForAccount(stack.Catalog, account, id)
		if err != nil {
			return "", err
		}
		if action == "link" {
			appearance, err := profiles.ReadAppearance(root)
			if err != nil {
				return "", err
			}
			appearance.Apply(stack.Catalog, links)
		}
		for _, link := range links {
			if action == "link" {
				fmt.Fprintln(&output, link.Link)
			} else if action == "available-routes" && link.Protocol == stackstate.Naive {
				fmt.Fprintln(&output, link.Route)
			}
		}
	}
	return output.String(), nil
}

// PrepareDeployment rebuilds exports and retains the controller lock until the caller closes it.
func PrepareDeployment(root string) (*os.File, error) {
	t, err := begin(root)
	if err != nil {
		return nil, err
	}
	err = exportClients(root, t.current)
	if err != nil {
		t.lock.Close()
		return nil, err
	}
	return t.lock, nil
}

func exportClients(root string, stack stackstate.Stack) error {
	appearance, err := profiles.ReadAppearance(root)
	if err != nil {
		return err
	}
	return profiles.Export(filepath.Join(root, "clients"), stack.Catalog, stack.Accounts, appearance)
}

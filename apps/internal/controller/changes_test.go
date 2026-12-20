package controller

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestPublicationFailureAndInterruptedExportRecovery(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("controller uses the Linux deployment file lock")
	}
	root := t.TempDir()
	err := os.WriteFile(filepath.Join(root, ".env"), []byte("NAIVE_DOMAIN=notes.example.com\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = User(root, "add", "mom", nil); err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(root, ".state", "users")
	before, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "clients", "mom", "share-link.txt")
	oldLink, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct{ action, name string }{{"add", "rejected"}, {"remove", "mom"}} {
		current, err := begin(root)
		if err != nil {
			t.Fatal(err)
		}
		accounts, err := stackstate.ChangeAccounts(current.current.Accounts, current.current.Catalog, operation.action, operation.name, nil, false)
		if err != nil {
			current.lock.Close()
			t.Fatal(err)
		}
		blocked := filepath.Join(current.state, "blocked")
		if err = os.MkdirAll(blocked, 0700); err != nil {
			current.lock.Close()
			t.Fatal(err)
		}
		next := stackstate.Stack{Catalog: current.current.Catalog, Accounts: accounts}
		err = current.publish("blocked", stackstate.Registry(accounts), next, true)
		current.lock.Close()
		if err == nil {
			t.Fatal("publication unexpectedly succeeded")
		}
		raw, err := os.ReadFile(registry)
		if err != nil || string(raw) != string(before) {
			t.Fatal("publication failure modified the authoritative registry")
		}
		raw, err = os.ReadFile(link)
		if err != nil || string(raw) != string(oldLink) {
			t.Fatal("publication failure did not restore the old export")
		}
		if _, err = os.Stat(filepath.Join(root, "clients", "rejected", "share-link.txt")); !os.IsNotExist(err) {
			t.Fatal("unpublished account export remained")
		}
	}

	current, err := begin(root)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := stackstate.ChangeAccounts(current.current.Accounts, current.current.Catalog, "remove", "mom", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(current.state, "publication-pending")
	err = writeState(marker, "users", registry)
	if err != nil {
		t.Fatal(err)
	}
	err = profiles.Export(filepath.Join(root, "clients"), current.current.Catalog, accounts)
	current.lock.Close() // Simulate process death before registry publication.
	if err != nil {
		t.Fatal(err)
	}
	if _, err = User(root, "list", "", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(link)
	if err != nil || string(raw) != string(oldLink) {
		t.Fatal("recovery from the committed registry failed")
	}
	if _, err = os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("publication marker was not cleared after recovery")
	}
}

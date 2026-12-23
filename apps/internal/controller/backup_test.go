package controller

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEncryptedControllerBackupAndRestore(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("controller runtime lock is Linux-specific")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("NAIVE_DOMAIN=notes.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := User(root, "subscription", "default", nil); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".state/routes.conf":                     "# label direct Permanent route\n",
		".state/exit-policy/exit-a.registration": "fixture node enrollment",
		"data/node-policy/signing.key":           "fixture signing identity",
		"ctl":                                    "fixture deployment revision",
		"caddy/go.mod":                           "fixture Caddy module",
		"scripts/update-controller.sh":           "fixture controller update script",
	}
	for name, data := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	registry := filepath.Join(root, ".state", "users")
	before, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "controller.orem")
	passphrase := "fixture long passphrase"
	runtimeLock, err := HoldRuntime(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = Backup(root, output, passphrase); err == nil {
		t.Fatal("backup raced the running controller")
	}
	runtimeLock.Close()
	if err = Backup(root, output, passphrase); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "restored")
	if err = Restore(output, destination, "incorrect passphrase"); err == nil {
		t.Fatal("wrong passphrase decrypted the archive")
	}
	if _, err = os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("failed restore created a controller")
	}
	if err = Restore(output, destination, passphrase); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(destination, ".state", "users"))
	if err != nil || string(after) != string(before) {
		t.Fatal("account credentials or subscription identity changed")
	}
	for name, want := range files {
		raw, err := os.ReadFile(filepath.Join(destination, name))
		if err != nil || string(raw) != want {
			t.Fatalf("restored file differs: %s", name)
		}
	}
	if _, err = os.Stat(filepath.Join(destination, ".state", "exit-policy", PolicyRecoveryFile)); err != nil {
		t.Fatal("restored controller did not authorize policy version recovery")
	}
	if err = Restore(output, destination, passphrase); err == nil {
		t.Fatal("restore overwrote an existing controller")
	}
}

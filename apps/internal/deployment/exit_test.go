//go:build linux

package deployment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootstrapExitPreservesRegistration(t *testing.T) {
	root := t.TempDir()
	tlsDir := filepath.Join(root, "tls")
	bin := filepath.Join(root, "bin")
	for _, dir := range []string{tlsDir, bin} {
		err := os.MkdirAll(dir, 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		err := os.WriteFile(filepath.Join(tlsDir, name), []byte("fixture"), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\nexit 0\n"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("EXIT_TLS_DIR", tlsDir)
	t.Setenv("EXIT_BIND", "127.0.0.1")
	registration := func(token string) string {
		return "exit-a\nhttps://master.example.com/exit-policy/exit-a\n" + token + "\n" + strings.Repeat("a", 64) + "\n"
	}
	first := registration(strings.Repeat("b", 64))
	err = BootstrapExit(root, strings.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ".env.node")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	err = BootstrapExit(root, strings.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	err = BootstrapExit(root, strings.NewReader(registration(strings.Repeat("c", 64))))
	if err == nil {
		t.Fatal("bootstrap replaced registration")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatal("registration changed")
	}
}

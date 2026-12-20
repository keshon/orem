//go:build linux

package gateway

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrepareComposeRetainsExistingIdentity(t *testing.T) {
	root := t.TempDir()
	host := "exit.example.com"
	err := PrepareCompose(root, host, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	signer := filepath.Join(root, "data", "relay-signer")
	gateway := filepath.Join(root, "data", "relay-gateway")
	ca, err := (Signer{Cert: filepath.Join(signer, "ca.pem"), Key: filepath.Join(signer, "ca.key")}).Load(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(gateway, "gateway.pem"), filepath.Join(gateway, "gateway.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err = pair.Leaf.VerifyHostname(host); err != nil {
		t.Fatal(err)
	}
	if err = pair.Leaf.CheckSignatureFrom(ca.Leaf); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(signer, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	err = PrepareCompose(root, host, os.Getuid(), os.Getgid())
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(signer, "ca.key"))
	if err != nil || string(before) != string(after) {
		t.Fatal("repeat setup changed the existing CA")
	}
}

package certificates

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRefreshRetainsValidBundleDuringRenewal(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "exit"), 0700); err != nil {
		t.Fatal(err)
	}
	source := &Source{Host: "exit.example.com", TLSDir: root, State: root}
	cert, key := issue(t, 1, 24*time.Hour)
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("cert.pem", cert)
	write("key.pem", key)
	if err := source.Refresh(); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(source.Path())
	if err != nil {
		t.Fatal(err)
	}
	cert, key = issue(t, 2, 48*time.Hour)
	write("cert.pem", cert)
	if err := source.Refresh(); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(source.Path())
	if err != nil || !bytes.Equal(old, current) {
		t.Fatal("an incomplete renewal replaced the valid bundle")
	}
	write("key.pem", key)
	if err := source.Refresh(); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(source.Path(), source.Path())
	if err != nil || pair.Leaf.SerialNumber.Int64() != 2 {
		t.Fatal("renewed certificate was not published")
	}
}

func issue(t *testing.T, serial int64, lifetime time.Duration) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"exit.example.com"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
}

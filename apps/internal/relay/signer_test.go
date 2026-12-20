package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
)

func TestIssuerUsesAtomicSignerWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	files := signerFiles{cert: filepath.Join(dir, "ca.pem"), key: filepath.Join(dir, "ca.key"), active: filepath.Join(dir, "active.pem")}
	oldCA := makeTestSigner(t, files.cert, files.key, 1)
	newCert, newKey := filepath.Join(dir, "next.pem"), filepath.Join(dir, "next.key")
	newCA := makeTestSigner(t, newCert, newKey, 2)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	store := enrollment.Store(dir)
	err = store.Register("entry-a", publicKey)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: enrollment.RenewalSubject("entry-a", time.Now())}}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(enrollment.Renewal{Route: "entry-a", CSR: csr})
	if err != nil {
		t.Fatal(err)
	}

	handler := issuerHandler(files, store, 90*24*time.Hour, true, "", "", nil)
	check := func(want int, root *x509.Certificate) {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/renew", bytes.NewReader(body)))
		if response.Code != want {
			t.Fatalf("got status %d, want %d", response.Code, want)
		}
		if root == nil {
			return
		}
		var identity enrollment.Identity
		err := json.Unmarshal(response.Body.Bytes(), &identity)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(identity.Certificate)
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		err = leaf.CheckSignatureFrom(root)
		if err != nil {
			t.Fatal(err)
		}
	}

	check(http.StatusOK, oldCA)
	next, err := os.ReadFile(newCert)
	if err != nil {
		t.Fatal(err)
	}
	private, err := os.ReadFile(newKey)
	if err != nil {
		t.Fatal(err)
	}
	err = publishCertificate(files.active, append(next, private...))
	if err != nil {
		t.Fatal(err)
	}
	check(http.StatusOK, newCA)

	err = publishCertificate(files.active, next)
	if err != nil {
		t.Fatal(err)
	}
	check(http.StatusServiceUnavailable, nil)
}

func makeTestSigner(t *testing.T, cert, key string, serial int64) *x509.Certificate {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	writeTestPEM(t, cert, "CERTIFICATE", der)
	writeTestKey(t, key, signer)
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

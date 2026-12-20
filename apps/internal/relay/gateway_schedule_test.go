package relay

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestGatewaySchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		var checks []time.Duration
		var alerts int

		check := func() error {
			checks = append(checks, time.Since(start))
			if len(checks) == 1 {
				return errors.New("certificate unavailable")
			}
			if len(checks) == 3 {
				cancel()
			}
			return nil
		}
		report := func(context.Context, error) { alerts++ }

		checkGatewayOnSchedule(ctx, gatewayCheckInterval, gatewayRetryInterval, check, report)
		if len(checks) != 3 || checks[0] != 0 || checks[1] != time.Hour || checks[2] != 25*time.Hour || alerts != 1 {
			t.Fatalf("check times %v, sent %d alerts", checks, alerts)
		}
	})
}

func TestGatewayRenewalUsesExistingKey(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	caCert, caKey := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	cert, key := filepath.Join(dir, "gateway.pem"), filepath.Join(dir, "gateway.key")
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(100 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	writeTestPEM(t, caCert, "CERTIFICATE", der)
	writeTestKey(t, caKey, signer)
	ca, err := tls.LoadX509KeyPair(caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}

	gateway, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const name = "gateway.example.com"
	der, before, err := issueGateway(&gateway.PublicKey, ca, name, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	writeTestPEM(t, cert, "CERTIFICATE", der)
	writeTestKey(t, key, gateway)

	err = renewGatewayWithSigner(cert, key, signerFiles{cert: caCert, key: caKey}, name, 90*24*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	renewed, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	_, err = renewed.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name})
	if err != nil || !renewed.Leaf.NotAfter.After(before) || !gateway.PublicKey.Equal(renewed.Leaf.PublicKey) {
		t.Fatalf("unexpected renewed certificate: %v", err)
	}
	err = checkSigner(signerFiles{cert: caCert, key: caKey}, now.Add(11*24*time.Hour))
	if err == nil {
		t.Fatal("expected near-expiry CA warning")
	}
}

func writeTestKey(t *testing.T, path string, key *ecdsa.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writeTestPEM(t, path, "PRIVATE KEY", der)
}

func writeTestPEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	err := os.WriteFile(path, data, 0600)
	if err != nil {
		t.Fatal(err)
	}
}

package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// EnsureGatewayIdentity creates a complete local issuer and gateway identity atomically.
func EnsureGatewayIdentity(dir, host string) error {
	_, err := os.Stat(dir)
	if err == nil {
		return renewGatewayWithSigner(filepath.Join(dir, "gateway.pem"), filepath.Join(dir, "gateway.key"), signerFiles{cert: filepath.Join(dir, "signer.pem"), key: filepath.Join(dir, "signer.pem"), active: filepath.Join(dir, "active.pem")}, host, 90*24*time.Hour, false)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	now := time.Now()
	bundle, err := generateRelayCA(now)
	if err != nil {
		return err
	}
	ca, err := tls.X509KeyPair(bundle, bundle)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, _, err := issueGateway(&key.PublicKey, ca, host, now, 90*24*time.Hour)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}

	work, err := os.MkdirTemp(filepath.Dir(dir), ".gateway-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	files := map[string][]byte{
		"signer.pem":  bundle,
		"ca.pem":      encodeRoot(ca.Leaf),
		"gateway.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"gateway.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}),
	}
	for name, data := range files {
		err = nodepolicy.WritePrivate(filepath.Join(work, name), data)
		if err != nil {
			return err
		}
	}
	return os.Rename(work, dir)
}

package relay

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"time"
)

func renewGatewayWithSigner(certPath, keyPath string, signer signerFiles, name string, lifetime time.Duration, force bool) error {
	if name == "" || lifetime < time.Minute || lifetime > 90*24*time.Hour {
		return errors.New("gateway renewal requires a DNS name and a lifetime from one minute to 90 days")
	}
	gateway, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	now := time.Now()
	if !force && gateway.Leaf.NotAfter.Sub(now) > 30*24*time.Hour {
		return nil
	}
	if err = gateway.Leaf.VerifyHostname(name); err != nil {
		return err
	}

	ca, err := signer.load(now)
	if err != nil {
		return err
	}
	der, expiry, err := issueGateway(gateway.Leaf.PublicKey, ca, name, now, lifetime)
	if err != nil {
		return err
	}
	err = publishCertificate(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil {
		return err
	}
	log.Printf("renewed gateway certificate for %s; expires %s", name, expiry.UTC().Format(time.RFC3339))
	return nil
}

func issueGateway(publicKey any, ca tls.Certificate, name string, now time.Time, lifetime time.Duration) ([]byte, time.Time, error) {
	parent := ca.Leaf
	if parent == nil || !parent.IsCA || now.Before(parent.NotBefore) || !now.Before(parent.NotAfter) {
		return nil, time.Time{}, errors.New("invalid or expired relay CA")
	}
	signer, ok := ca.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, time.Time{}, errors.New("relay CA has no signing key")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, time.Time{}, err
	}
	expiry := now.Add(lifetime)
	if parent.NotAfter.Before(expiry) {
		expiry = parent.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: expiry,
		DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signer)
	return der, expiry, err
}

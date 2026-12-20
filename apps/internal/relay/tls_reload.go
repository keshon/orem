package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"sync/atomic"
	"time"
)

func loadRoots(path string) (*x509.CertPool, error) {
	bundle, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseRoots(bundle)
}

func parseRoots(bundle []byte) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	count := 0
	for remaining := bytes.TrimSpace(bundle); len(remaining) != 0; {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("invalid peer CA bundle")
		}
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid peer CA bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, errors.New("peer CA bundle must contain CA certificates")
		}
		roots.AddCert(cert)
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return nil, errors.New("peer CA contains no certificates")
	}
	return roots, nil
}

func reloadTLS(ctx context.Context, active *atomic.Pointer[tls.Config], mode, cert, key, ca string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var lastError string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := refreshTLS(active, mode, cert, key, ca)
		if err == nil {
			lastError = ""
		} else if err.Error() != lastError {
			lastError = err.Error()
			log.Printf("reload relay TLS: %v", err)
		}
	}
}

func refreshTLS(active *atomic.Pointer[tls.Config], mode, cert, key, ca string) error {
	current := active.Load()
	roots, err := loadRoots(ca)
	if err != nil {
		return err
	}
	next := current.Clone()
	if mode == "entry" {
		if current.RootCAs.Equal(roots) {
			return nil
		}
		next.RootCAs = roots
	} else {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return err
		}
		_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		if err != nil {
			return err
		}
		if current.ClientCAs.Equal(roots) && bytes.Equal(pair.Leaf.Raw, current.Certificates[0].Leaf.Raw) {
			return nil
		}
		next.ClientCAs = roots
		next.Certificates = []tls.Certificate{pair}
	}
	active.Store(next)
	log.Printf("reloaded %s TLS certificate or trust bundle", mode)
	return nil
}

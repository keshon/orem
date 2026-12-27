package relay

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/gateway"
)

type renewal struct {
	route, endpoint, httpsCA, certPath string
	target                             *atomic.Pointer[string]
	active                             *atomic.Pointer[tls.Config]
	key                                crypto.Signer
	keyPEM                             []byte
	caPath, triggerPath                string
	lastTrigger                        string
	current                            atomic.Pointer[tls.Certificate]
}

func startRenewal(ctx context.Context, config *tls.Config, active *atomic.Pointer[tls.Config], route string, target *atomic.Pointer[string], cert, key, ca, endpoint, httpsCA string, interval time.Duration) error {
	r, err := newRenewal(config, active, route, target, cert, key, ca, endpoint, httpsCA)
	if err != nil {
		return err
	}
	go r.run(ctx, interval)
	return nil
}

func newRenewal(config *tls.Config, active *atomic.Pointer[tls.Config], route string, target *atomic.Pointer[string], cert, key, ca, endpoint, httpsCA string) (*renewal, error) {
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.User != nil {
		return nil, errors.New("renewal requires an HTTPS endpoint")
	}
	initial := config.Certificates[0]
	signingKey, ok := initial.PrivateKey.(crypto.Signer)
	if !ok || enrollment.CertificateRoute(initial.Leaf) != route {
		return nil, errors.New("entry identity does not match the renewal route")
	}
	keyPEM, err := os.ReadFile(key)
	if err != nil {
		return nil, err
	}
	r := &renewal{route: route, target: target, active: active, endpoint: endpoint, httpsCA: httpsCA, certPath: cert,
		key: signingKey, keyPEM: keyPEM, caPath: ca, triggerPath: filepath.Join(filepath.Dir(cert), "renew-now")}
	r.current.Store(&initial)
	config.Certificates = nil
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return r.current.Load(), nil
	}
	return r, nil
}

func (r *renewal) run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		err := r.check(time.Now())
		if err != nil {
			log.Printf("renew relay certificate for %s: %v", r.route, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (r *renewal) check(now time.Time) error {
	trigger, err := os.ReadFile(r.triggerPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	forced := len(trigger) > 0 && string(trigger) != r.lastTrigger
	previous := r.current.Load()
	localBundle, err := os.ReadFile(r.caPath)
	if err != nil {
		return err
	}
	roots, err := parseRoots(localBundle)
	if err != nil {
		return err
	}
	if !r.active.Load().RootCAs.Equal(roots) {
		// Report only trust loaded by the transport.
		return nil
	}
	template := &x509.CertificateRequest{Subject: pkix.Name{
		CommonName:   enrollment.RenewalSubject(r.route, now),
		SerialNumber: enrollment.RotationStatus(localBundle, previous.Leaf),
	}}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, r.key)
	if err != nil {
		return err
	}
	identity, err := requestEnrollment(r.endpoint, r.httpsCA, enrollment.Renewal{Route: r.route, CSR: csr})
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(identity.Certificate, r.keyPEM)
	if err != nil || identity.Route != r.route || enrollment.CertificateRoute(pair.Leaf) != r.route {
		return errors.New("issuer returned an identity for a different route or key")
	}
	if identity.Trust != nil && !bytes.Equal(localBundle, identity.Trust.Bundle) {
		err = identity.Trust.Verify(localBundle)
		if err != nil {
			return err
		}
		next, err := parseRoots(identity.Trust.Bundle)
		if err != nil {
			return err
		}
		// Keep the currently installed identity usable through the trust change.
		_, err = previous.Leaf.Verify(x509.VerifyOptions{Roots: next, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return err
		}
		_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: next, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return err
		}
		err = gateway.PublishCertificate(r.caPath, identity.Trust.Bundle)
		if err != nil {
			return err
		}
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return err
	}
	sameSigner := bytes.Equal(pair.Leaf.RawIssuer, previous.Leaf.RawIssuer) &&
		bytes.Equal(pair.Leaf.AuthorityKeyId, previous.Leaf.AuthorityKeyId)
	due := previous.Leaf.NotAfter.Sub(now) <= 30*24*time.Hour
	if !forced && sameSigner && (!due || !pair.Leaf.NotAfter.After(previous.Leaf.NotAfter)) {
		return r.probeDuringRotation(identity.Trust != nil)
	}

	err = gateway.PublishCertificate(r.certPath, identity.Certificate)
	if err != nil {
		return err
	}
	r.current.Store(&pair)
	if forced {
		r.lastTrigger = string(trigger)
	}
	log.Printf("renewed relay certificate for %s; expires %s", r.route, pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return r.probeDuringRotation(identity.Trust != nil)
}

func (r *renewal) probeDuringRotation(pending bool) error {
	if !pending {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: r.active.Load()}
	conn, err := dialer.DialContext(ctx, "tcp", *r.target.Load())
	if err != nil {
		return err
	}
	defer conn.Close()
	if !prepareStream(conn, r.route, "") {
		return errors.New("could not send rotation probe route")
	}
	return nil
}

// Package enrollment binds a relay key to a stable route through a single-use invitation.
package enrollment

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Request struct {
	Token string `json:"token"`
	CSR   []byte `json:"csr"`
}

type Identity struct {
	Route       string       `json:"route"`
	Certificate []byte       `json:"certificate"`
	CA          []byte       `json:"ca"`
	Trust       *SignedTrust `json:"trust,omitempty"`
}

type Renewal struct {
	Route string `json:"route"`
	CSR   []byte `json:"csr"`
}

type Issuer struct {
	Store            Store
	CA               tls.Certificate
	Lifetime         time.Duration
	Rotation         *RotationExchange
	AllowReplacement func(route string) bool
	PeerWrites       *sync.Mutex
}

func CertificateRoute(cert *x509.Certificate) string {
	if len(cert.URIs) != 1 {
		return ""
	}
	uri := cert.URIs[0]
	route := uri.Opaque
	if uri.String() != "naive-route:"+route || !ValidRoute(route) {
		return ""
	}
	return route
}

func (i Issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request Request
	body := http.MaxBytesReader(w, r.Body, 8192)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&request)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid enrollment request.", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(request.CSR)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "Invalid certificate request.", http.StatusBadRequest)
		return
	}

	if i.PeerWrites != nil {
		i.PeerWrites.Lock()
		defer i.PeerWrites.Unlock()
	}
	now := time.Now()
	invite, err := i.Store.Claim(request.Token, now)
	if err != nil {
		http.Error(w, "Invitation is invalid, expired or already used.", http.StatusForbidden)
		return
	}
	identity, err := i.issue(invite.Route, csr, now)
	if err != nil {
		http.Error(w, "Unable to enroll this route.", http.StatusConflict)
		return
	}
	if invite.Replaces != "" {
		if i.PeerWrites == nil || i.AllowReplacement == nil || !i.AllowReplacement(invite.Route) {
			http.Error(w, "The relay route is active or its policy is unavailable.", http.StatusConflict)
			return
		}
		err = i.Store.Replace(invite, csr.RawSubjectPublicKeyInfo)
	} else {
		err = i.Store.Register(invite.Route, csr.RawSubjectPublicKeyInfo)
	}
	if err != nil {
		http.Error(w, "Unable to register this route.", http.StatusConflict)
		return
	}
	writeIdentity(w, identity)
}

func RenewalSubject(route string, now time.Time) string {
	return route + ":" + strconv.FormatInt(now.Unix(), 10)
}

func (i Issuer) Renew(w http.ResponseWriter, r *http.Request) {
	var request Renewal
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	err := decoder.Decode(&request)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid renewal request.", http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(request.CSR)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, "Invalid certificate request.", http.StatusBadRequest)
		return
	}

	now := time.Now()
	route, stamp, found := strings.Cut(csr.Subject.CommonName, ":")
	seconds, err := strconv.ParseInt(stamp, 10, 64)
	delta := now.Sub(time.Unix(seconds, 0))
	if err != nil || !found || route != request.Route || delta < -2*time.Minute ||
		delta > 10*time.Minute || !i.Store.Check(route, csr.RawSubjectPublicKeyInfo) {
		http.Error(w, "This key cannot renew the route certificate.", http.StatusForbidden)
		return
	}
	if csr.Subject.SerialNumber != "" && i.Rotation != nil {
		i.rotationRenew(w, csr, route, now)
		return
	}
	identity, err := i.issue(route, csr, now)
	if err != nil {
		http.Error(w, "Could not renew the certificate.", http.StatusServiceUnavailable)
		return
	}
	writeIdentity(w, identity)
}

func writeIdentity(w http.ResponseWriter, identity Identity) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(identity)
}

func (i Issuer) issue(route string, csr *x509.CertificateRequest, now time.Time) (Identity, error) {
	parent := i.CA.Leaf
	if parent == nil || !parent.IsCA || !now.Before(parent.NotAfter) || now.Before(parent.NotBefore) {
		return Identity{}, errors.New("invalid or expired relay CA")
	}
	key, ok := i.CA.PrivateKey.(crypto.Signer)
	if !ok {
		return Identity{}, errors.New("relay CA has no signing key")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Identity{}, err
	}
	lifetime := i.Lifetime
	if lifetime == 0 {
		lifetime = 90 * 24 * time.Hour
	}
	expiry := now.Add(lifetime)
	if parent.NotAfter.Before(expiry) {
		expiry = parent.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: expiry,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{{Scheme: "naive-route", Opaque: route}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, csr.PublicKey, key)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		Route: route, Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parent.Raw}),
	}, nil
}

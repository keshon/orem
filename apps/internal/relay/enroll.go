package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
)

func enroll(endpoint, caPath, route, state string, stdin io.Reader) error {
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Host == "" ||
		address.User != nil || !enrollment.ValidRoute(route) || state == "" {
		return errors.New("enroll requires an HTTPS URL, route ID and private state directory")
	}
	err = os.MkdirAll(state, 0o700)
	if err != nil {
		return err
	}
	entry := filepath.Join(state, "entry")
	_, err = os.Stat(entry)
	if err == nil {
		pair, err := tls.LoadX509KeyPair(filepath.Join(entry, "entry.pem"), filepath.Join(entry, "entry.key"))
		if err != nil || enrollment.CertificateRoute(pair.Leaf) != route {
			return errors.New("saved entry identity could not be read or belongs to another route")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	token, err := io.ReadAll(io.LimitReader(stdin, 128))
	if err != nil {
		return err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	request := enrollment.Request{Token: strings.TrimSpace(string(token)), CSR: csr}
	identity, err := requestEnrollment(endpoint, caPath, request)
	if err != nil {
		return err
	}
	return saveIdentity(state, route, identity, key)
}

func requestEnrollment(endpoint, caPath string, request any) (enrollment.Identity, error) {
	var identity enrollment.Identity
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath != "" {
		ca, err := os.ReadFile(caPath)
		if err != nil {
			return identity, err
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(ca) {
			return identity, errors.New("invalid enrollment CA")
		}
	}
	body, err := json.Marshal(request)
	if err != nil {
		return identity, err
	}
	client := http.Client{
		Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: config},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return identity, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return identity, fmt.Errorf("enrollment endpoint returned HTTP %d", response.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&identity)
	return identity, err
}

func saveIdentity(state, route string, identity enrollment.Identity, key ed25519.PrivateKey) error {
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	pair, err := tls.X509KeyPair(identity.Certificate, keyPEM)
	if err != nil || identity.Route != route || enrollment.CertificateRoute(pair.Leaf) != route {
		return errors.New("issuer returned an identity for a different route or key")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(identity.CA) {
		return errors.New("issuer returned an invalid CA")
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return err
	}

	dir, err := os.MkdirTemp(state, ".entry-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	files := map[string][]byte{"entry.pem": identity.Certificate, "entry.key": keyPEM, "ca.pem": identity.CA}
	for name, contents := range files {
		err = os.WriteFile(filepath.Join(dir, name), contents, 0o600)
		if err != nil {
			return err
		}
	}
	return os.Rename(dir, filepath.Join(state, "entry"))
}

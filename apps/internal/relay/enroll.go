package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func serveIssuer(listen string, signer signerFiles, store enrollment.Store, lifetime time.Duration, rotation, exitPolicy string) error {
	if listen == "" || store == "" || lifetime < time.Minute || lifetime > 90*24*time.Hour {
		return errors.New("issuer requires a private listener, enrollment state and certificate lifetime from one minute to 90 days")
	}
	_, err := signer.load(time.Now())
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	var peerWrites sync.Mutex
	mux.HandleFunc("POST /enroll", issuerHandler(signer, store, lifetime, false, rotation, exitPolicy, &peerWrites))
	mux.HandleFunc("POST /renew", issuerHandler(signer, store, lifetime, true, rotation, "", nil))
	if exitPolicy != "" {
		mux.HandleFunc("POST /invite/{route}", relayControl(exitPolicy, store, "invite", &peerWrites))
		mux.HandleFunc("POST /replace/{route}", relayControl(exitPolicy, store, "replace", &peerWrites))
		mux.HandleFunc("POST /retire/{route}", relayControl(exitPolicy, store, "retire", &peerWrites))
		mux.HandleFunc("GET /peer/{route}", relayControl(exitPolicy, store, "peer", &peerWrites))
	}
	server := http.Server{
		Addr: listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, MaxHeaderBytes: 8192,
	}
	return server.ListenAndServe()
}

func relayControl(dir string, store enrollment.Store, action string, peerWrites *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snapshot, err := nodepolicy.Installed(dir)
		values := r.Header.Values("Authorization")
		if err != nil || len(snapshot.RelayControl) != 64 || len(values) != 1 ||
			subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+snapshot.RelayControl)) != 1 {
			http.Error(w, "Forbidden.", http.StatusForbidden)
			return
		}
		route := r.PathValue("route")
		if !enrollment.ValidRoute(route) {
			http.Error(w, "Invalid route ID.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if action == "retire" {
			if slices.Contains(snapshot.RelayRoutes, route) {
				http.Error(w, "The relay route is active on this exit.", http.StatusConflict)
				return
			}
			peerWrites.Lock()
			err := store.Retire(route)
			peerWrites.Unlock()
			if err != nil {
				http.Error(w, "Could not retire the relay identity.", http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte("{}"))
			return
		}
		if action == "invite" || action == "replace" {
			now := time.Now()
			var token string
			if action == "replace" {
				if slices.Contains(snapshot.RelayRoutes, route) {
					http.Error(w, "The relay route is active on this exit.", http.StatusConflict)
					return
				}
				peerWrites.Lock()
				token, err = store.InviteReplacement(route, now)
				peerWrites.Unlock()
			} else {
				token, err = store.Invite(route, now)
			}
			if err != nil {
				http.Error(w, "Route already enrolled or invitation unavailable.", http.StatusConflict)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"token": token})
			return
		}
		peerWrites.Lock()
		defer peerWrites.Unlock()
		peer, err := store.Lookup(enrollment.Address(route))
		if err != nil || peer.Route != route {
			http.NotFound(w, r)
			return
		}
		if peer.ReplacementPending(time.Now()) {
			http.Error(w, "A replacement key is waiting to enroll.", http.StatusConflict)
			return
		}
		json.NewEncoder(w).Encode(peer)
	}
}

func issuerHandler(signer signerFiles, store enrollment.Store, lifetime time.Duration, renew bool, rotation, exitPolicy string, peerWrites *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pair, err := signer.load(time.Now())
		if err != nil {
			http.Error(w, "Relay signer unavailable.", http.StatusServiceUnavailable)
			return
		}
		issuer := enrollment.Issuer{Store: store, CA: pair, Lifetime: lifetime, PeerWrites: peerWrites}
		if renew {
			if rotation != "" {
				issuer.Rotation = &enrollment.RotationExchange{Directory: rotation}
			}
			issuer.Renew(w, r)
			return
		}
		if exitPolicy != "" {
			issuer.AllowReplacement = func(route string) bool {
				snapshot, err := nodepolicy.Installed(exitPolicy)
				return err == nil && len(snapshot.RelayControl) == 64 && !slices.Contains(snapshot.RelayRoutes, route)
			}
		}
		issuer.ServeHTTP(w, r)
	}
}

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

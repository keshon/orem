package gateway

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
)

const relayWarningWindow = 21 * 24 * time.Hour

type relayObservation struct {
	Key         string
	Certificate string
	Gateway     string
	PEM         []byte
	Expires     time.Time
	retryAfter  time.Time
}

type Observations struct {
	dir    string
	mu     sync.Mutex
	routes map[string]relayObservation
}

func (o *Observations) Record(route string, cert, gateway *x509.Certificate) {
	fingerprint := sha256.Sum256(cert.Raw)
	key := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	current := relayObservation{
		Key:         hex.EncodeToString(key[:]),
		Certificate: hex.EncodeToString(fingerprint[:]),
		Expires:     cert.NotAfter.UTC(),
		PEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
	}

	if gateway != nil {
		gatewayID := sha256.Sum256(gateway.Raw)
		current.Gateway = hex.EncodeToString(gatewayID[:])
	}

	o.mu.Lock()
	defer o.mu.Unlock()
	previous := o.routes[route]
	if previous.Certificate == current.Certificate && previous.Gateway == current.Gateway && (previous.retryAfter.IsZero() || time.Now().Before(previous.retryAfter)) {
		return
	}

	err := writeRelayObservation(o.dir, route, current)
	if err != nil {
		log.Printf("record relay certificate for %s: %v", route, err)
		current.retryAfter = time.Now().Add(time.Minute)
	}
	o.routes[route] = current
}

func writeRelayObservation(dir, route string, record relayObservation) error {
	file, err := os.CreateTemp(dir, ".observed-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(record)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), filepath.Join(dir, route+".json"))
}

func checkRelayCertificates(store enrollment.Store, dir string, now time.Time) (error, error) {
	peers, err := store.Peers()
	if err != nil {
		return nil, fmt.Errorf("read enrolled relay registry: %w", err)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Route < peers[j].Route })

	var warnings, unknown []error
	for _, peer := range peers {
		data, err := os.ReadFile(filepath.Join(dir, peer.Route+".json"))
		var observed relayObservation
		if err != nil || json.Unmarshal(data, &observed) != nil || observed.Key != peer.Key || observed.Expires.IsZero() {
			unknown = append(unknown, fmt.Errorf("%s: no matching certificate observation", peer.Route))
			continue
		}
		if !observed.Expires.After(now.Add(relayWarningWindow)) {
			warnings = append(warnings, fmt.Errorf("%s: last observed certificate expires %s",
				peer.Route, observed.Expires.Format(time.RFC3339)))
		}
	}
	return errors.Join(warnings...), errors.Join(unknown...)
}

func NewObservations(dir string) *Observations {
	return &Observations{dir: dir, routes: make(map[string]relayObservation)}
}

package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
)

const rotationWindow = 180 * 24 * time.Hour
const rotationProofAge = 3 * time.Hour
const rotationOverlapAfterSwitch = 24 * time.Hour

type caRotation struct {
	dir, observations                    string
	gatewayCert, gatewayKey, gatewayName string
	signer                               signerFiles
	store                                enrollment.Store
	overlap                              time.Duration
	lifetime                             time.Duration
}

func (r caRotation) advance(now time.Time) error {
	current, err := r.signer.load(now)
	if err != nil {
		return err
	}
	candidatePath := filepath.Join(filepath.Dir(r.signer.active), "rotation-next.pem")
	if r.signer.active == "" || r.observations == "" || r.store == "" {
		return errors.New("CA rotation requires atomic signer, gateway observations and enrollment state")
	}
	candidate, err := os.ReadFile(candidatePath)
	if errors.Is(err, os.ErrNotExist) {
		if current.Leaf.NotAfter.After(now.Add(rotationWindow)) {
			return nil
		}
		candidate, err = r.prepare(current, candidatePath, now)
	}
	if err != nil {
		return err
	}
	pending, err := os.Stat(candidatePath)
	if err != nil {
		return err
	}
	next, err := tls.X509KeyPair(candidate, candidate)
	if err != nil {
		return err
	}
	nextRoot := encodeRoot(next.Leaf)
	activeIsNext := bytes.Equal(current.Leaf.Raw, next.Leaf.Raw)
	oldRoot, err := os.ReadFile(filepath.Join(r.dir, "previous-root.pem"))
	if err != nil {
		return err
	}
	overlap := append(bytes.Clone(oldRoot), nextRoot...)
	exchange := filepath.Join(r.dir, "trust.json")
	var publication enrollment.SignedTrust
	err = readRotationJSON(exchange, &publication)
	published := publication.Bundle
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	gatewayTrust := filepath.Join(filepath.Dir(r.gatewayCert), "ca.pem")

	settled := filepath.Join(r.dir, "settled.json")
	if activeIsNext && len(published) == 0 {
		var previous enrollment.SignedTrust
		err := readRotationJSON(settled, &previous)
		if err == nil && bytes.Equal(previous.Bundle, nextRoot) {
			return os.Remove(candidatePath)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	wait := func(ready bool, err error, phase string) error {
		if err != nil {
			return err
		}
		if !ready && now.Sub(pending.ModTime()) >= 72*time.Hour {
			return fmt.Errorf("CA rotation waiting for relay confirmations during %s", phase)
		}
		return nil
	}

	switch {
	case !activeIsNext:
		if !bytes.Equal(published, overlap) {
			return publishTrust(gatewayTrust, exchange, overlap, current)
		}
		ready, err := r.confirmed(overlap, false, now)
		if err != nil || !ready {
			return wait(ready, err, "trust overlap")
		}
		return publishCertificate(r.signer.active, candidate)
	case !bytes.Equal(published, nextRoot):
		err := r.ensureGateway(next.Leaf)
		if err != nil {
			return err
		}
		activated, err := os.Stat(r.signer.active)
		if err != nil {
			return err
		}
		if now.Before(activated.ModTime().Add(r.overlap)) {
			return nil
		}
		ready, err := r.confirmed(overlap, true, now)
		if err != nil || !ready {
			return wait(ready, err, "new certificate")
		}
		return publishTrust(gatewayTrust, exchange, nextRoot, current)
	default:
		ready, err := r.confirmed(nextRoot, true, now)
		if err != nil || !ready {
			return wait(ready, err, "old root retirement")
		}
		err = os.Rename(exchange, settled)
		if err != nil {
			return err
		}
		err = os.Remove(candidatePath)
		if err != nil {
			return err
		}
		log.Print("retired previous relay CA")
		return nil
	}
}

func (r caRotation) prepare(current tls.Certificate, candidatePath string, now time.Time) ([]byte, error) {
	err := os.MkdirAll(r.dir, 0700)
	if err != nil {
		return nil, err
	}
	err = publishCertificate(filepath.Join(r.dir, "previous-root.pem"), encodeRoot(current.Leaf))
	if err != nil {
		return nil, err
	}
	candidate, err := generateRelayCA(now)
	if err != nil {
		return nil, err
	}
	err = publishCertificate(candidatePath, candidate)
	if err != nil {
		return nil, err
	}
	log.Print("prepared successor relay CA")
	return candidate, nil
}

func publishTrust(gateway, exchange string, trust []byte, signer tls.Certificate) error {
	signed, err := enrollment.SignTrust(trust, signer)
	if err != nil {
		return err
	}
	data, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	err = publishCertificate(gateway, trust)
	if err != nil {
		return err
	}
	return publishCertificate(exchange, data)
}

func (r caRotation) ensureGateway(root *x509.Certificate) error {
	pair, err := tls.LoadX509KeyPair(r.gatewayCert, r.gatewayKey)
	if err != nil {
		return err
	}
	if pair.Leaf.CheckSignatureFrom(root) == nil {
		return nil
	}
	return renewGatewayWithSigner(r.gatewayCert, r.gatewayKey, r.signer, r.gatewayName, r.lifetime, true)
}

func (r caRotation) confirmed(bundle []byte, requireObserved bool, now time.Time) (bool, error) {
	peers, err := r.store.Peers()
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(bundle)
	want := hex.EncodeToString(sum[:])
	var gatewayID string
	var signer tls.Certificate
	if requireObserved {
		gateway, err := tls.LoadX509KeyPair(r.gatewayCert, r.gatewayKey)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(gateway.Leaf.Raw)
		gatewayID = hex.EncodeToString(sum[:])
		signer, err = r.signer.load(now)
		if err != nil {
			return false, err
		}
	}
	for _, peer := range peers {
		var proof enrollment.RotationProof
		err := readRotationJSON(filepath.Join(r.dir, peer.Route+".json"), &proof)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if proof.Key != peer.Key || proof.Trust != want || proof.Received.Before(now.Add(-rotationProofAge)) {
			return false, nil
		}
		if !requireObserved {
			continue
		}

		var observation relayObservation
		err = readRotationJSON(filepath.Join(r.observations, peer.Route+".json"), &observation)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		block, _ := pem.Decode(observation.PEM)
		if block == nil || observation.Key != peer.Key || observation.Certificate != proof.Certificate || observation.Gateway != gatewayID {
			return false, nil
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return false, err
		}
		if leaf.CheckSignatureFrom(signer.Leaf) != nil || !leaf.NotAfter.After(now) {
			return false, nil
		}
	}
	return true, nil
}

func readRotationJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	err = json.Unmarshal(data, value)
	if err != nil {
		return fmt.Errorf("decode relay rotation state %s: %w", filepath.Base(path), err)
	}
	return nil
}

func encodeRoot(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func generateRelayCA(now time.Time) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Naive relay CA " + serial.Text(16)},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(5, 0, 0),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})...), nil
}

package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
)

func TestRotationWaitsForEveryRelayAndItsNewHandshake(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	files := signerFiles{cert: filepath.Join(dir, "ca.pem"), key: filepath.Join(dir, "ca.key"), active: filepath.Join(dir, "active.pem")}
	old := makeTestSigner(t, files.cert, files.key, 1)
	gatewayCert, gatewayKey := filepath.Join(dir, "gateway.pem"), filepath.Join(dir, "gateway.key")
	gateway, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeTestKey(t, gatewayKey, gateway)
	original, err := files.load(now)
	if err != nil {
		t.Fatal(err)
	}
	const name = "gateway.example.com"
	gatewayDER, _, err := issueGateway(&gateway.PublicKey, original, name, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	writeTestPEM(t, gatewayCert, "CERTIFICATE", gatewayDER)
	store := enrollment.Store(filepath.Join(dir, "enrolled"))
	keys := map[string][]byte{"entry-a": []byte("a"), "entry-b": []byte("b"), "entry-c": []byte("c")}
	for route, key := range keys {
		if err := store.Register(route, key); err != nil {
			t.Fatal(err)
		}
	}
	exchange, observations := filepath.Join(dir, "exchange"), filepath.Join(dir, "observed")
	if err := os.Mkdir(observations, 0700); err != nil {
		t.Fatal(err)
	}

	r := caRotation{dir: exchange, observations: observations, gatewayCert: gatewayCert, gatewayKey: gatewayKey,
		gatewayName: name, signer: files, store: store, lifetime: 90 * 24 * time.Hour, overlap: rotationOverlapAfterSwitch}
	candidatePath := filepath.Join(dir, "rotation-next.pem")
	_, err = r.prepare(original, candidatePath, now)
	if err != nil {
		t.Fatal(err)
	}
	advance := func() {
		t.Helper()
		err := r.advance(now)
		if err != nil {
			t.Fatal(err)
		}
	}
	advance()
	var publication enrollment.SignedTrust
	err = readRotationJSON(filepath.Join(exchange, "trust.json"), &publication)
	overlap := publication.Bundle
	if publication.Verify(encodeRoot(old)) != nil {
		t.Fatal("overlap did not verify against the old root")
	}
	if err != nil {
		t.Fatal(err)
	}

	proof := func(route string, bundle []byte, leaf, gateway string, leafPEM []byte) {
		t.Helper()
		peer, err := store.Lookup(enrollment.Address(route))
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(bundle)
		value := enrollment.RotationProof{Key: peer.Key, Trust: hex.EncodeToString(hash[:]), Certificate: leaf, Received: now}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := publishCertificate(filepath.Join(exchange, route+".json"), raw); err != nil {
			t.Fatal(err)
		}
		if leafPEM != nil {
			raw, err = json.Marshal(relayObservation{Key: peer.Key, Certificate: leaf, Gateway: gateway, PEM: leafPEM})
			if err != nil {
				t.Fatal(err)
			}
			if err := publishCertificate(filepath.Join(observations, route+".json"), raw); err != nil {
				t.Fatal(err)
			}
		}
	}
	proof("entry-a", overlap, "", "", nil)
	proof("entry-b", overlap, "", "", nil)
	advance()
	if _, err := os.Stat(files.active); !os.IsNotExist(err) {
		t.Fatal("switched signer before the third relay acknowledged overlap")
	}
	proof("entry-c", overlap, "", "", nil)
	advance()
	next, err := files.load(now)
	if err != nil || next.Leaf.Equal(old) {
		t.Fatalf("new signer not activated: %v", err)
	}
	advance()
	pair, err := tls.LoadX509KeyPair(gatewayCert, gatewayKey)
	if err != nil || pair.Leaf.CheckSignatureFrom(next.Leaf) != nil {
		t.Fatalf("gateway still on old CA: %v", err)
	}
	past := now.Add(-rotationOverlapAfterSwitch - time.Minute)
	if err := os.Chtimes(files.active, past, past); err != nil {
		t.Fatal(err)
	}
	advance()
	trustPath := filepath.Join(exchange, "trust.json")
	err = readRotationJSON(trustPath, &publication)
	got := publication.Bundle
	if err != nil || string(got) != string(overlap) {
		t.Fatal("retired old root without new handshakes")
	}

	leaf, _, err := issueGateway(&gateway.PublicKey, next, name, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafHash := sha256.Sum256(leaf)
	gatewayHash := sha256.Sum256(pair.Leaf.Raw)
	leafID := hex.EncodeToString(leafHash[:])
	gatewayID := hex.EncodeToString(gatewayHash[:])
	leafFile := filepath.Join(dir, "leaf.pem")
	writeTestPEM(t, leafFile, "CERTIFICATE", leaf)
	leafPEM, err := os.ReadFile(leafFile)
	if err != nil {
		t.Fatal(err)
	}
	for route := range keys {
		proof(route, overlap, leafID, gatewayID, leafPEM)
	}
	advance()
	newRoot := encodeRoot(next.Leaf)
	err = readRotationJSON(trustPath, &publication)
	got = publication.Bundle
	if err != nil || string(got) != string(newRoot) || publication.Verify(overlap) != nil || publication.Verify(encodeRoot(old)) == nil {
		t.Fatal("old root was not retired")
	}
	for route := range keys {
		proof(route, newRoot, leafID, gatewayID, leafPEM)
	}
	advance()
	if _, err := os.Stat(candidatePath); !os.IsNotExist(err) {
		t.Fatalf("rotation did not finish: %v", err)
	}
}

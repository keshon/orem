package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestReplaceInactiveRelayKey(t *testing.T) {
	const route = "entry-a"
	dir := t.TempDir()
	state := t.TempDir()
	store := enrollment.Store(dir)
	files := Signer{Cert: filepath.Join(dir, "ca.pem"), Key: filepath.Join(dir, "ca.key")}
	root := makeTestSigner(t, files.Cert, files.Key, 1)
	const node = "exit-b"
	control := strings.Repeat("a", 64)
	public, policyKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy := nodepolicy.InstalledPolicy{Dir: state, Node: node, Key: public}
	publish := func(routes ...string) {
		t.Helper()
		snapshot := nodepolicy.Snapshot{Node: node, RelayControl: control, RelayRoutes: routes}
		signed, _, err := nodepolicy.UpdateSnapshot(filepath.Join(dir, "policy"), snapshot, policyKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = nodepolicy.Apply(state, node, public, signed)
		if err != nil {
			t.Fatal(err)
		}
	}
	old := []byte("old public key")
	if err = store.Register(route, old); err != nil {
		t.Fatal(err)
	}
	var peerWrites sync.Mutex
	replacement := relayControl(policy, store, "replace", &peerWrites)
	invite := func(token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/replace/"+route, nil)
		r.SetPathValue("route", route)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		replacement.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("invitation status %d, want %d", w.Code, want)
		}
		if want != http.StatusOK {
			return ""
		}
		var reply struct{ Token string }
		if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || len(reply.Token) != 64 {
			t.Fatal("invalid invitation response")
		}
		return reply.Token
	}
	issuer := issuerHandler(files, store, time.Hour, false, "", policy, &peerWrites)
	checkPeer := func(want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/peer/"+route, nil)
		r.SetPathValue("route", route)
		r.Header.Set("Authorization", "Bearer "+control)
		w := httptest.NewRecorder()
		relayControl(policy, store, "peer", &peerWrites)(w, r)
		if w.Code != want {
			t.Fatalf("readiness during replacement: status %d, want %d", w.Code, want)
		}
	}
	claim := func(token string, want int) {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(enrollment.Request{Token: token, CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		issuer.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/enroll", bytes.NewReader(body)))
		if w.Code != want {
			t.Fatalf("redemption status %d, want %d: %s", w.Code, want, w.Body.String())
		}
		if want != http.StatusOK {
			return
		}
		var identity enrollment.Identity
		if err = json.Unmarshal(w.Body.Bytes(), &identity); err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(identity.Certificate)
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || enrollment.CertificateRoute(leaf) != route || leaf.CheckSignatureFrom(root) != nil {
			t.Fatal("invalid replacement certificate")
		}
		if !store.Check(route, leaf.RawSubjectPublicKeyInfo) || store.Check(route, old) {
			t.Fatal("replacement did not retire the old key")
		}
	}

	publish(route, "entry-b")
	invite("wrong", http.StatusForbidden)
	invite(control, http.StatusConflict)
	publish("entry-b")
	blocked := invite(control, http.StatusOK)
	publish(route, "entry-b")
	claim(blocked, http.StatusConflict)
	if !store.Check(route, old) {
		t.Fatal("active route lost its key")
	}
	publish("entry-b")
	stale := invite(control, http.StatusOK)
	first := invite(control, http.StatusOK)
	checkPeer(http.StatusConflict)
	if !store.Check(route, old) {
		t.Fatal("issuing a replacement revoked the original key")
	}
	claim(stale, http.StatusConflict)
	claim(first, http.StatusOK)
	checkPeer(http.StatusOK)
	claim(first, http.StatusForbidden)
}

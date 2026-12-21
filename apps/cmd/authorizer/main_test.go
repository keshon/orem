package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestLocalUnpublishedRouteAcceptsOnlyAnUnexpiredProbe(t *testing.T) {
	dir := t.TempDir()
	const route = "master-chain"
	peers := enrollment.Store(t.TempDir())
	err := peers.Register(route, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	login := "u" + strings.Repeat("a", 16)
	probeLogin := "u" + strings.Repeat("b", 16)
	password := strings.Repeat("a", 64)
	probePassword := strings.Repeat("b", 64)
	registry := filepath.Join(dir, "users")
	err = os.WriteFile(registry, []byte("user:"+login+":"+password+":enabled:::master-chain\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	probes := filepath.Join(dir, "relay-probes")
	err = os.Mkdir(probes, 0700)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(probes, route)
	err = os.WriteFile(path, []byte("probe:"+probeLogin+":"+probePassword+":enabled:::master-chain\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	a := authorizer{registry: registry, peers: peers}
	check := func(user, secret string, expected int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/authorize", nil)
		req.SetBasicAuth(user, secret)
		req.Header.Set("X-Naive-Ingress", "enrolled:"+enrollment.Address(route).String())
		result := httptest.NewRecorder()
		a.ServeHTTP(result, req)
		if result.Code != expected {
			t.Fatalf("authorization status %d, want %d", result.Code, expected)
		}
	}
	check(login, password, http.StatusForbidden)
	check(probeLogin, probePassword, http.StatusNoContent)
	past := time.Now().Add(-2 * time.Minute)
	err = os.Chtimes(path, past, past)
	if err != nil {
		t.Fatal(err)
	}
	check(probeLogin, probePassword, http.StatusForbidden)
	err = os.WriteFile(filepath.Join(dir, "routes.conf"), []byte(route+" 192.0.2.1:443\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	check(login, password, http.StatusNoContent)
	check(probeLogin, probePassword, http.StatusForbidden)
}

func TestRelayReadinessRequiresInstalledPolicy(t *testing.T) {
	const route = "via-relay"
	peers := enrollment.Store(t.TempDir())
	err := peers.Register(route, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	address := enrollment.Address(route)
	peer, err := peers.Lookup(address)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := authorizer{exitPolicy: nodepolicy.InstalledPolicy{Dir: state, Node: "exit-b", Key: public}, peers: peers}
	request := httptest.NewRequest(http.MethodGet, "/relay-ready", nil)
	request.Header.Set("X-Naive-Ingress", "enrolled:"+address.String())
	request.Header.Set("X-Naive-Probe-Key", peer.Key)
	check := func(want string) {
		t.Helper()
		result := httptest.NewRecorder()
		a.relayReady(result, request)
		if result.Code != http.StatusNoContent || result.Header().Get("X-Naive-Policy-Ready") != want {
			t.Fatalf("readiness before/after policy: status=%d, header=%q", result.Code, result.Header().Get("X-Naive-Policy-Ready"))
		}
	}
	check("")
	snapshot := nodepolicy.Snapshot{Node: "exit-b", RelayRoutes: []string{route}}
	signed, _, err := nodepolicy.UpdateSnapshot(filepath.Join(state, "candidate"), snapshot, private)
	if err != nil {
		t.Fatal(err)
	}
	_, err = nodepolicy.Apply(state, snapshot.Node, public, signed)
	if err != nil {
		t.Fatal(err)
	}
	check("true")
	err = os.WriteFile(filepath.Join(state, "node-policy.json"), []byte(`{"payload":"e30=","signature":""}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestAuthorizationVerifiesInstalledPolicy(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const node = "exit-b"
	login := "u" + strings.Repeat("a", 16)
	password := strings.Repeat("b", 64)
	registry := "user:" + login + ":" + password + ":enabled:::direct\n"
	signed, err := nodepolicy.Sign(node, 1, []byte(registry), private)
	if err != nil {
		t.Fatal(err)
	}
	wrongNode, err := nodepolicy.Sign("exit-other", 1, []byte(registry), private)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := nodepolicy.Sign(node, 1, []byte(registry), otherKey)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Payload   json.RawMessage `json:"payload"`
		Signature []byte          `json:"signature"`
	}
	err = json.Unmarshal(signed, &envelope)
	if err != nil {
		t.Fatal(err)
	}
	var payload nodepolicy.Snapshot
	err = json.Unmarshal(envelope.Payload, &payload)
	if err != nil {
		t.Fatal(err)
	}
	payload.Version++
	envelope.Payload, err = json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	modifiedPayload, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	err = json.Unmarshal(signed, &envelope)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Signature[0] ^= 1
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	keyPath := filepath.Join(t.TempDir(), "public.key")
	err = os.WriteFile(keyPath, []byte(hex.EncodeToString(public)+"\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := nodepolicy.LoadInstalledPolicy(state, node, "", keyPath, true)
	if err != nil {
		t.Fatal(err)
	}
	a := authorizer{exitPolicy: policy}
	check := func(t *testing.T, wantAuth, wantHealth int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/authorize", nil)
		req.SetBasicAuth(login, password)
		req.Header.Set("X-Naive-Ingress", "direct")
		response := httptest.NewRecorder()
		a.ServeHTTP(response, req)
		if response.Code != wantAuth {
			t.Fatalf("authorization status %d, want %d", response.Code, wantAuth)
		}
		response = httptest.NewRecorder()
		a.health(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if response.Code != wantHealth {
			t.Fatalf("health status %d, want %d", response.Code, wantHealth)
		}
	}
	// An uncommitted policy cannot authorize traffic, even before the enrollment marker exists.
	err = nodepolicy.WritePrivate(filepath.Join(state, "node-policy.json"), signed)
	if err != nil {
		t.Fatal(err)
	}
	check(t, http.StatusServiceUnavailable, http.StatusServiceUnavailable)
	for _, test := range []struct {
		name string
		data []byte
		want int
	}{
		{"valid", signed, http.StatusNoContent},
		{"tampered", tampered, http.StatusServiceUnavailable},
		{"modified-payload", modifiedPayload, http.StatusServiceUnavailable},
		{"wrong-node", wrongNode, http.StatusServiceUnavailable},
		{"wrong-key", wrongKey, http.StatusServiceUnavailable},
		{"malformed", []byte("{}"), http.StatusServiceUnavailable},
		{"restored", signed, http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := nodepolicy.WritePrivate(filepath.Join(state, "node-active.json"), test.data)
			if err != nil {
				t.Fatal(err)
			}
			check(t, test.want, test.want)
		})
	}
	// Legacy exits have a single installed snapshot rather than a staged and committed pair.
	a.exitPolicy.Unified = false
	check(t, http.StatusNoContent, http.StatusNoContent)
	revokedRegistry := strings.Replace(registry, ":enabled:", ":disabled:", 1) +
		"other:u" + strings.Repeat("c", 16) + ":" + strings.Repeat("d", 64) + ":enabled:::direct\n"
	revoked, err := nodepolicy.Sign(node, 2, []byte(revokedRegistry), private)
	if err != nil {
		t.Fatal(err)
	}
	err = nodepolicy.WritePrivate(filepath.Join(state, "node-policy.json"), revoked)
	if err != nil {
		t.Fatal(err)
	}
	check(t, http.StatusForbidden, http.StatusNoContent)
}

func TestAuthorizationReadsPublishedRegistry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users")
	a := authorizer{registry: path}
	publish := func(rows string) {
		t.Helper()
		candidate := filepath.Join(dir, "candidate")
		err := os.WriteFile(candidate, []byte(rows), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		err = os.Rename(candidate, path)
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(login, password string, want int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/authorize", nil)
		request.SetBasicAuth(login, password)
		response := httptest.NewRecorder()
		a.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("authorization for %q returned %d, want %d", login, response.Code, want)
		}
	}

	oldLogin, newLogin := "u"+strings.Repeat("a", 16), "u"+strings.Repeat("b", 16)
	oldPassword, newPassword := strings.Repeat("a", 64), strings.Repeat("b", 64)
	legacy := "legacy:" + oldLogin + ":" + oldPassword
	active := "active:" + newLogin + ":" + newPassword + ":enabled:\n"
	checkHealth := func(want int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		response := httptest.NewRecorder()
		a.health(response, request)
		if response.Code != want {
			t.Fatalf("registry health returned %d, want %d", response.Code, want)
		}
	}
	check(oldLogin, oldPassword, http.StatusServiceUnavailable)
	publish("")
	checkHealth(http.StatusServiceUnavailable)
	publish(legacy + ":disabled:\n")
	checkHealth(http.StatusServiceUnavailable)
	publish(legacy + "\n" + active)
	checkHealth(http.StatusNoContent)
	check(oldLogin, oldPassword, http.StatusNoContent)
	check(newLogin, newPassword, http.StatusNoContent)
	check(newLogin, "wrong", http.StatusForbidden)

	publish(legacy + ":disabled:\n" + active)
	check(oldLogin, oldPassword, http.StatusForbidden)
	check(newLogin, newPassword, http.StatusNoContent)
	publish(active + "invalid row\n")
	checkHealth(http.StatusServiceUnavailable)
	check(newLogin, newPassword, http.StatusServiceUnavailable)
}

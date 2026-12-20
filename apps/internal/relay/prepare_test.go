package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"github.com/keshon/orem/apps/internal/gateway"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestPrepareRelayIdentityEnrollsAndAuthenticatesWithoutActivation(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	pki := filepath.Join(dir, "pki")
	err := gateway.EnsureIdentity(pki, "gateway.example.test")
	if err != nil {
		t.Fatal(err)
	}
	files := gateway.Signer{Cert: filepath.Join(pki, "signer.pem"), Key: filepath.Join(pki, "signer.pem")}
	pair, err := files.Load(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root := pair.Leaf
	store := enrollment.Store(dir)
	const route = "route-a"
	token, err := store.Invite(route, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer := httptest.NewTLSServer(enrollment.Issuer{Store: store, CA: pair, Lifetime: time.Hour})
	defer issuer.Close()
	httpsCA := filepath.Join(dir, "https.pem")
	err = os.WriteFile(httpsCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0600)
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"gateway.example.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, public, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	gateway := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13,
	})
	verified := make(chan string, 1)
	go func() {
		conn, err := gateway.Accept()
		if err != nil {
			verified <- ""
			return
		}
		defer conn.Close()
		tlsConn := conn.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			verified <- ""
			return
		}
		relay := tcpRelay{store: store}
		verified <- relay.readRoute(tlsConn, root)
	}()
	plan := nodepolicy.RelayIdentityPlan{ID: "0102030405060708090a0b0c0d0e0f10", URL: issuer.URL,
		Token: token, Gateway: listener.Addr().String(), ServerName: "gateway.example.test"}
	err = prepareRelayIdentity(t.Context(), route, plan, state, httpsCA)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case actual := <-verified:
		if actual != route {
			t.Fatalf("authenticated route = %q", actual)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gateway did not receive the staged entry")
	}
	if _, err := os.Stat(filepath.Join(state, "prepared-"+plan.ID, "entry", "entry.key")); err != nil {
		t.Fatal("staged private key was not retained")
	}
	if _, err := os.Stat(filepath.Join(state, "relay-active.json")); !os.IsNotExist(err) {
		t.Fatal("staging changed the active relay state")
	}

	policyKey, policySigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plan.URL = "https://gateway.example.test/relay-enroll"
	snapshot := nodepolicy.Snapshot{
		Node:  "relay-a",
		Relay: &nodepolicy.RelayConfig{Route: route, Upstream: plan.Gateway, Prepare: &plan},
	}
	_, _, err = nodepolicy.UpdateSnapshot(preparedPathFile(state, plan.ServerName), snapshot, policySigner)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source := nodepolicy.Source{Dir: state, Node: snapshot.Node, Key: policyKey, RelayRoute: route}
	var restored atomic.Pointer[relayPaths]
	restorePreparedRelay(ctx, source, &restored, httpsCA)
	if restored.Load() == nil || (*restored.Load())[plan.ServerName] == nil {
		t.Fatal("signed prepared path was not restored")
	}
	path := (*restored.Load())[plan.ServerName]
	if path.upstream != plan.Gateway || path.tls.Load().ServerName != plan.ServerName {
		t.Fatal("restored path uses the wrong gateway")
	}
}

package relay

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"github.com/keshon/orem/apps/internal/gateway"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
)

func TestManagedEntryOpensRestoresAndDrains(t *testing.T) {
	dir := t.TempDir()
	gateway, issuer, origin, roots := managedEntryFixture(t, dir)
	const route = "new-route"
	token, err := enrollment.Store(dir).Invite(route, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	port := reserved.Addr().(*net.TCPAddr).Port
	entries, err := managedListeners(strconv.Itoa(port), make(chan struct{}, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()

	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := nodepolicy.Snapshot{Node: "relay-a", Relay: &nodepolicy.RelayConfig{
		Route: "old-route", Upstream: "primary.example.test:443",
		Listener: &nodepolicy.RelayListenerPlan{
			Route: route, Port: uint16(port),
			Identity: nodepolicy.RelayIdentityPlan{
				ID: "0102030405060708090a0b0c0d0e0f10", URL: issuer.URL + "/relay-enroll",
				Token: token, Gateway: gateway, ServerName: "gateway.example.test",
			},
		},
	}}
	candidate := filepath.Join(dir, "pending.json")
	current := filepath.Join(dir, "relay-active.json")
	_, _, err = nodepolicy.UpdateSnapshot(candidate, snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := nodepolicy.ReadVerified(candidate, snapshot.Node, public)
	if err != nil {
		t.Fatal(err)
	}
	cfg := verified.Relay
	err = entries.apply(t.Context(), cfg, cfg.Upstream, candidate, current, roots)
	if err == nil || len(entries.current) != 0 {
		t.Fatal("occupied port was applied")
	}
	if _, err := os.Stat(current); !os.IsNotExist(err) {
		t.Fatal("occupied port advanced the applied snapshot")
	}
	reserved.Close()
	err = entries.apply(t.Context(), cfg, cfg.Upstream, candidate, current, roots)
	if err != nil {
		t.Fatal(err)
	}

	check := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		conn, err := net.DialTimeout("tcp", address, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(origin.Certificate())
		stream := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: "example.com"})
		return stream, bufio.NewReader(stream)
	}
	exchange := func(conn net.Conn, reader *bufio.Reader) {
		t.Helper()
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || string(body) != "new route" {
			t.Fatalf("managed listener response %q: %v", body, err)
		}
	}
	conn, reader := check()
	exchange(conn, reader)
	entries.close()
	exchange(conn, reader)

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if fresh, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		fresh.Close()
		t.Fatal("retired listener accepted another connection")
	}
	conn.Close()
	saved, err := nodepolicy.ReadVerified(current, snapshot.Node, public)
	if err != nil {
		t.Fatal(err)
	}
	if err := entries.restore(t.Context(), saved.Relay, dir, roots); err != nil {
		t.Fatal(err)
	}
	conn, reader = check()
	exchange(conn, reader)
	previous := entries.current[uint16(port)]
	if err := entries.restore(t.Context(), saved.Relay, dir, roots); err != nil {
		t.Fatal(err)
	}
	if entries.current[uint16(port)] != previous {
		t.Fatal("local reconciliation replaced a healthy listener")
	}
	previous.socket.Close()
	select {
	case <-previous.done:
	case <-time.After(time.Second):
		t.Fatal("listener did not stop")
	}
	if err := entries.restore(t.Context(), saved.Relay, dir, roots); err != nil {
		t.Fatal(err)
	}
	if entries.current[uint16(port)] == previous {
		t.Fatal("local reconciliation retained the failed listener")
	}
	conn, reader = check()
	exchange(conn, reader)
}

func managedEntryFixture(t *testing.T, dir string) (string, *httptest.Server, *httptest.Server, string) {
	t.Helper()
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
	handler := enrollment.Issuer{Store: store, CA: pair, Lifetime: time.Hour}
	mux := http.NewServeMux()
	mux.Handle("POST /relay-enroll", handler)
	mux.HandleFunc("POST /relay-renew", handler.Renew)
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	roots := filepath.Join(dir, "https.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"gateway.example.test"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, public, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The production gateway prepends the authenticated route before forwarding.
		io.WriteString(w, "new route")
	}))
	t.Cleanup(origin.Close)
	target := origin.Listener.Addr().String()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	// Consume the route preface at the fixture exit before forwarding the inner TLS connection.
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn := tls.Server(raw, config)
				if err := conn.Handshake(); err != nil {
					return
				}
				relay := tcpRelay{store: store}
				if relay.readRoute(conn, cert) != "new-route" {
					return
				}
				backend, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer backend.Close()
				transport.ProxyTCP(conn, backend)
			}()
		}
	}()
	return listener.Addr().String(), issuer, origin, roots
}

func TestManagedTransitPreservesEndToEndTLS(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "transit")
	}))
	defer origin.Close()
	reserved, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	entries, err := managedListeners(strconv.Itoa(port), make(chan struct{}, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()
	config := &nodepolicy.RelayConfig{Route: "transit-node", Address: "127.0.0.1",
		Listener: &nodepolicy.RelayListenerPlan{
			Route: "chain", Port: uint16(port), ForwardTo: origin.Listener.Addr().String(),
			Identity: nodepolicy.RelayIdentityPlan{ID: "test-transit-generation"},
		},
	}
	dir := t.TempDir()
	candidate := filepath.Join(dir, "pending.json")
	current := filepath.Join(dir, "active.json")
	if err := os.WriteFile(candidate, []byte("verified transit fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := entries.apply(t.Context(), config, "", candidate, current, ""); err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{Timeout: time.Second}
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	conn, err := tls.DialWithDialer(&dialer, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		&tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	entries.close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "transit" {
		t.Fatalf("transit did not forward TLS traffic: %q, %v", body, err)
	}
}

func TestManagedListenersKeepBothRoutesWhenAddingAndRemovingThird(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "transit")
	}))
	defer origin.Close()

	ports := make([]string, 0, 3)
	plans := make([]nodepolicy.RelayListenerPlan, 0, 3)
	var reservations []net.Listener
	for _, route := range []string{"first", "second", "third"} {
		listener, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		reservations = append(reservations, listener)
		port := listener.Addr().(*net.TCPAddr).Port
		ports = append(ports, strconv.Itoa(port))
		plans = append(plans, nodepolicy.RelayListenerPlan{
			Route: route, Port: uint16(port), ForwardTo: origin.Listener.Addr().String(),
			Identity: nodepolicy.RelayIdentityPlan{ID: route},
		})
	}
	for _, listener := range reservations {
		listener.Close()
	}
	entries, err := managedListeners(ports[0]+","+ports[1]+","+ports[2], make(chan struct{}, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()
	dir := t.TempDir()
	candidate := filepath.Join(dir, "pending.json")
	current := filepath.Join(dir, "active.json")
	err = os.WriteFile(candidate, []byte("verified listener fixture"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(plans []nodepolicy.RelayListenerPlan) {
		t.Helper()
		config := &nodepolicy.RelayConfig{Route: "relay-node", Address: "127.0.0.1", Listeners: plans}
		err := entries.apply(t.Context(), config, "", candidate, current, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	apply(plans[:2])
	first, second := entries.current[plans[0].Port], entries.current[plans[1].Port]
	dialer := net.Dialer{Timeout: time.Second}
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	connect := func(index int) *tls.Conn {
		t.Helper()
		address := net.JoinHostPort("127.0.0.1", ports[index])
		conn, err := tls.DialWithDialer(&dialer, "tcp", address,
			&tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		err = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	a, b := connect(0), connect(1)
	apply(plans)
	c := connect(2)
	apply(plans[:2])
	if entries.current[plans[0].Port] != first || entries.current[plans[1].Port] != second {
		t.Fatal("adding or removing a listener replaced an existing socket")
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort("127.0.0.1", ports[2]))
	if err == nil {
		conn.Close()
		t.Fatal("the removed port still accepts new connections")
	}
	for _, stream := range []*tls.Conn{a, b, c} {
		_, err = io.WriteString(stream, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(stream), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "transit" {
			t.Fatalf("existing connection did not forward TLS traffic: %q, %v", body, err)
		}
	}
	entries.close()
	delete(entries.ports, plans[1].Port)
	config := &nodepolicy.RelayConfig{Route: "relay-node", Address: "127.0.0.1", Listeners: plans[:2]}
	if err := entries.restore(t.Context(), config, dir, ""); err == nil {
		t.Fatal("restore did not report the unavailable port")
	}
	connect(0)
	if entries.matches(plans[:2]) {
		t.Fatal("partial restore must not acknowledge the entire policy")
	}
	entries.ports[plans[1].Port] = true
	if err := entries.apply(t.Context(), config, "", candidate, current, ""); err != nil {
		t.Fatal(err)
	}
	connect(1)
}

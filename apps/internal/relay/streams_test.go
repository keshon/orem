package relay

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/gateway"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
)

func TestStreamServicesThroughTransitWithoutUDP(t *testing.T) {
	dir := t.TempDir()
	_, issuer, origin, roots := managedEntryFixture(t, dir)
	store := enrollment.Store(dir)
	token, err := store.Invite("new-route", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := relayTLS("gateway", filepath.Join(dir, "pki/gateway.pem"), filepath.Join(dir, "pki/gateway.key"), filepath.Join(dir, "pki/ca.pem"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	snapshot := nodepolicy.Snapshot{Node: "exit", OptionalLinks: true, RelayRoutes: []string{"new-route"}}
	_, _, err = nodepolicy.UpdateSnapshot(filepath.Join(dir, "node-active.json"), snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}

	// The Naive adapter alone consumes the authenticated PROXY prefix.
	naive := streamTestListener(t, func(front net.Conn) {
		var line []byte
		for len(line) < 256 {
			var b [1]byte
			if _, err := io.ReadFull(front, b[:]); err != nil {
				return
			}
			line = append(line, b[0])
			if b[0] == '\n' {
				break
			}
		}
		if string(line) != "PROXY TCP6 "+enrollment.Address("new-route").String()+" ::1 1 1\r\n" {
			return
		}
		transport.ForwardTCP(front, origin.Listener.Addr().String(), time.Second)
	})
	target := new(atomic.Pointer[string])
	target.Store(&naive)
	active := new(atomic.Pointer[tls.Config])
	active.Store(serverTLS)
	server := tcpRelay{exit: true, upstream: target, tls: active, store: store, policy: nodepolicy.InstalledPolicy{Dir: dir, Node: "exit", Key: public, Unified: true}}
	gateway := streamTestListener(t, server.forward)
	transit := streamTestListener(t, func(front net.Conn) { transport.ForwardTCP(front, gateway, time.Second) })
	plan := nodepolicy.RelayIdentityPlan{ID: "0102030405060708090a0b0c0d0e0f10", URL: issuer.URL + "/relay-enroll", Token: token, Gateway: transit, ServerName: "gateway.example.test"}
	err = prepareRelayIdentity(t.Context(), "new-route", plan, dir, roots)
	if err != nil {
		t.Fatal(err)
	}
	path, err := preparedRelayPath(t.Context(), "new-route", plan, dir, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer path.cancel()
	entryTarget := new(atomic.Pointer[string])
	entryTarget.Store(&transit)
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(origin.Certificate())
	entry := tcpRelay{route: "new-route", upstream: entryTarget, tls: path.tls, service: nodepolicy.StreamNaive}
	address := streamTestListener(t, entry.forward)
	client, err := tls.Dial("tcp", address, &tls.Config{RootCAs: clientRoots, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	check := func() {
		t.Helper()
		client.SetDeadline(time.Now().Add(3 * time.Second))
		_, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "new route" {
			t.Fatalf("stream payload changed: %q %v", body, err)
		}
	}
	check()
	// No WireGuard interface or link addresses exist in this fixture. A missing
	// UDP peer must not affect already established authenticated TCP streams.
	udp, err := net.Dial("udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	udp.SetDeadline(time.Now().Add(50 * time.Millisecond))
	udp.Write([]byte("unreachable peer"))
	var reply [16]byte
	_, err = udp.Read(reply[:])
	udp.Close()
	if err == nil {
		t.Fatal("unexpected UDP peer")
	}
	check()
	for _, service := range []nodepolicy.StreamService{0, 4, 255} {
		if _, err := server.streamTarget("new-route", service); err == nil {
			t.Fatalf("unknown service %d accepted", service)
		}
	}
	if _, err := server.streamTarget("new-route", 2); err == nil {
		t.Fatal("disabled service accepted")
	}
	conn, err := dialStream(t.Context(), gateway, path.tls.Load(), "new-route", 3)
	if err == nil {
		conn.Close()
		t.Fatal("disabled service accepted on the wire")
	}
	conn, err = dialStream(t.Context(), gateway, path.tls.Load(), "other-route", nodepolicy.StreamNaive)
	if err == nil {
		conn.Close()
		t.Fatal("certificate authorized a different route")
	}
	anonymous := path.tls.Load().Clone()
	anonymous.Certificates = nil
	anonymous.GetClientCertificate = nil
	conn, err = dialStream(t.Context(), gateway, anonymous, "new-route", nodepolicy.StreamNaive)
	if err == nil {
		conn.Close()
		t.Fatal("anonymous peer reached gateway service")
	}

}

func streamTestListener(t *testing.T, forward func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		transport.ServeTCP(listener, make(chan struct{}, 16), forward)
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	return listener.Addr().String()
}

func TestStreamTransitRejectsForeignSource(t *testing.T) {
	backend := streamTestListener(t, func(conn net.Conn) { conn.Write([]byte("allowed")) })
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	entries, err := managedListeners(strconv.Itoa(port), make(chan struct{}, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()
	config := &nodepolicy.RelayConfig{Route: "node", Address: "127.0.0.1", Listener: &nodepolicy.RelayListenerPlan{Route: "path", Port: uint16(port), ForwardTo: backend, MTLS: true, Peer: netip.MustParseAddr("192.0.2.10"), Identity: nodepolicy.RelayIdentityPlan{ID: "generation"}}}
	err = entries.restore(t.Context(), config, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	var value [1]byte
	if _, err := conn.Read(value[:]); err == nil {
		t.Fatal("foreign source reached transit backend")
	}
}

func TestStreamMigrationFailureKeepsOldListener(t *testing.T) {
	backend := streamTestListener(t, func(conn net.Conn) { conn.Write([]byte("old")) })
	reserved, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	entries, err := managedListeners(strconv.Itoa(port), make(chan struct{}, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()
	previous := &nodepolicy.RelayConfig{Route: "node", Address: "127.0.0.1", Listener: &nodepolicy.RelayListenerPlan{Route: "path", Port: uint16(port), ForwardTo: backend, Identity: nodepolicy.RelayIdentityPlan{ID: "generation"}}}
	err = entries.restore(t.Context(), previous, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	unavailable, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := unavailable.Addr().String()
	unavailable.Close()
	candidate := *previous
	listener := *previous.Listener
	listener.MTLS, listener.ForwardTo, listener.Peer = true, target, netip.MustParseAddr("127.0.0.1")
	candidate.Listener = &listener
	_, err = entries.stage(t.Context(), &candidate, t.TempDir(), "", true)
	if err == nil {
		t.Fatal("unreachable downstream was activated")
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	body, err := io.ReadAll(conn)
	if err != nil || string(body) != "old" {
		t.Fatalf("old listener lost during failed preparation: %q %v", body, err)
	}
}

func TestTCPRestoreDoesNotDependOnFailedUDPResources(t *testing.T) {
	before := nodepolicy.Snapshot{Registry: "same-grants", OptionalLinks: true, Forwards: []nodepolicy.Forward{{Route: "path", Service: nodepolicy.StreamNaive}, {Route: "path", UDP: true}}, Engines: []nodepolicy.Engine{{Route: "path", RealityPort: 30000, TrojanPort: 30001, HysteriaPort: 30000}, {Route: "direct", Bind: netip.MustParseAddr("192.0.2.1"), HysteriaPort: 31000}}}
	tcp := tcpResources(before)
	if len(tcp.Forwards) != 0 || tcp.Registry != before.Registry || len(tcp.Engines) != 1 || tcp.Engines[0] != before.Engines[1] {
		t.Fatal("UDP repair changed independent TCP or public direct resources")
	}
	if before.Engines[0].HysteriaPort != 30000 || len(before.Forwards) != 2 {
		t.Fatal("UDP repair modified the authoritative policy")
	}
}

func TestTwoTransitsKeepLegacyTLSWhenCandidateHandshakeFails(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("old route")) }))
	defer origin.Close()
	broken := streamTestListener(t, func(net.Conn) {}) // TCP opens, TLS cannot complete.
	makeTransit := func(target string) (*relayListeners, *nodepolicy.RelayConfig, string) {
		t.Helper()
		socket, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(socket.Addr().(*net.TCPAddr).Port)
		address := socket.Addr().String()
		socket.Close()
		listeners, err := managedListeners(strconv.Itoa(int(port)), make(chan struct{}, 8))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(listeners.close)
		config := &nodepolicy.RelayConfig{Route: "node", Address: "127.0.0.1", Listener: &nodepolicy.RelayListenerPlan{Route: "route", Port: port, ForwardTo: target, Identity: nodepolicy.RelayIdentityPlan{ID: "generation"}}}
		if err := listeners.restore(t.Context(), config, t.TempDir(), ""); err != nil {
			t.Fatal(err)
		}
		return listeners, config, address
	}
	last, lastPlan, lastAddress := makeTransit(origin.Listener.Addr().String())
	first, firstPlan, firstAddress := makeTransit(lastAddress)
	checkOld := func() {
		t.Helper()
		config := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", firstAddress, config)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(conn, "GET / HTTP/1.0\r\nHost: example.test\r\n\r\n")
		body, err := io.ReadAll(conn)
		if err != nil || !strings.Contains(string(body), "old route") {
			t.Fatalf("legacy path lost: %q %v", body, err)
		}
	}
	migrate := func(listeners *relayListeners, config *nodepolicy.RelayConfig, target string) {
		t.Helper()
		plan := *config.Listener
		plan.MTLS, plan.Peer = true, netip.MustParseAddr("127.0.0.1")
		plan.LegacyForwardTo, plan.ForwardTo = plan.ForwardTo, target
		candidate := *config
		candidate.Listener = &plan
		entries, err := listeners.stage(t.Context(), &candidate, t.TempDir(), "", true)
		if err != nil {
			t.Fatal(err)
		}
		listeners.activate(entries)
	}
	checkOld()
	migrate(last, lastPlan, broken)
	checkOld()
	alias := streamTestListener(t, func(c net.Conn) { transport.ForwardTCP(c, lastAddress, time.Second) })
	migrate(first, firstPlan, alias)
	checkOld()
	config := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	config.NextProtos = []string{streamALPN}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", firstAddress, config)
	if err == nil {
		conn.Close()
		t.Fatal("broken candidate passed TLS")
	}
	checkOld()
}

func TestPreparedProbeRenewsExpiredIdentitySynchronously(t *testing.T) {
	dir := t.TempDir()
	address, issuer, _, roots := managedEntryFixture(t, dir)
	token, err := enrollment.Store(dir).Invite("new-route", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	plan := nodepolicy.RelayIdentityPlan{ID: "0102030405060708090a0b0c0d0e0f10", URL: issuer.URL + "/relay-enroll", Token: token, Gateway: address, ServerName: "gateway.example.test"}
	if err := prepareRelayIdentity(t.Context(), "new-route", plan, dir, roots); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "prepared-"+plan.ID, "entry")
	certPath := filepath.Join(entry, "entry.pem")
	pair, err := tls.LoadX509KeyPair(certPath, filepath.Join(entry, "entry.key"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := (gateway.Signer{Cert: filepath.Join(dir, "pki", "signer.pem"), Key: filepath.Join(dir, "pki", "signer.pem")}).Load(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	expired := *pair.Leaf
	expired.NotBefore, expired.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &expired, ca.Leaf, pair.Leaf.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := preparedProbeTLS("new-route", plan, dir, roots)
	if err != nil {
		t.Fatal(err)
	}
	current, err := config.GetClientCertificate(&tls.CertificateRequestInfo{})
	if err != nil || !current.Leaf.NotAfter.After(time.Now()) {
		t.Fatal("probe retained expired identity", err)
	}
	onDisk, err := tls.LoadX509KeyPair(certPath, filepath.Join(entry, "entry.key"))
	if err != nil || !onDisk.Leaf.NotAfter.Equal(current.Leaf.NotAfter) {
		t.Fatal("renewed identity was not committed", err)
	}
}

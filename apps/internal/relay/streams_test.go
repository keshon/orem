package relay

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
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
	port := uint16(origin.Listener.Addr().(*net.TCPAddr).Port)
	snapshot := nodepolicy.Snapshot{Node: "exit", Streams: true, RelayRoutes: []string{"new-route"}, Engines: []nodepolicy.Engine{{Route: "new-route", StreamTCP: true, RealityPort: port, TrojanPort: port}}}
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
	entries := &relayListeners{ports: make(map[uint16]bool), current: map[uint16]*managedEntry{0: {plan: nodepolicy.RelayListenerPlan{Route: "new-route"}, path: path}}, slots: make(chan struct{}, 16)}
	runtime := &nodeRuntime{relay: relayRuntime{entries: entries}}
	t.Cleanup(func() {
		for _, socket := range runtime.forwards {
			socket.close()
		}
	})
	forwardPolicy := nodepolicy.Snapshot{Streams: true, Relay: &nodepolicy.RelayConfig{Address: "127.0.0.1", Listener: &nodepolicy.RelayListenerPlan{Route: "new-route", Streams: true, Identity: plan}}}
	var clients []*tls.Conn
	for _, service := range []nodepolicy.StreamService{nodepolicy.StreamNaive, nodepolicy.StreamReality, nodepolicy.StreamTrojan} {
		entry := tcpRelay{route: "new-route", upstream: entryTarget, tls: path.tls, service: service}
		address := ""
		if service == nodepolicy.StreamNaive {
			address = streamTestListener(t, entry.forward)
		} else {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
			listener.Close()
			entries.ports[endpoint.Port()] = true
			forwardPolicy.Forwards = append(forwardPolicy.Forwards, nodepolicy.Forward{Route: "new-route", Bind: endpoint, Target: netip.MustParseAddrPort(transit), Service: service})
			err = runtime.reconcileForwards(t.Context(), forwardPolicy)
			if err != nil {
				t.Fatal(err)
			}
			address = endpoint.String()
		}
		client, err := tls.Dial("tcp", address, &tls.Config{RootCAs: clientRoots, ServerName: "example.com", MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatalf("service %d: %v", service, err)
		}
		t.Cleanup(func() { client.Close() })
		clients = append(clients, client)
	}
	check := func() {
		t.Helper()
		for _, client := range clients {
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
	if _, err := server.streamTarget("other-route", nodepolicy.StreamReality); err == nil {
		t.Fatal("foreign route accepted")
	}
	snapshot.Engines[0].TrojanPort = 0
	_, _, err = nodepolicy.UpdateSnapshot(filepath.Join(dir, "node-active.json"), snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.streamTarget("new-route", nodepolicy.StreamTrojan); err == nil {
		t.Fatal("disabled service accepted")
	}
	conn, err := dialStream(t.Context(), gateway, path.tls.Load(), "new-route", nodepolicy.StreamTrojan)
	if err == nil {
		conn.Close()
		t.Fatal("disabled service accepted on the wire")
	}
	conn, err = dialStream(t.Context(), gateway, path.tls.Load(), "other-route", nodepolicy.StreamReality)
	if err == nil {
		conn.Close()
		t.Fatal("certificate authorized a different route")
	}
	anonymous := path.tls.Load().Clone()
	anonymous.Certificates = nil
	anonymous.GetClientCertificate = nil
	conn, err = dialStream(t.Context(), gateway, anonymous, "new-route", nodepolicy.StreamReality)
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
	config := &nodepolicy.RelayConfig{Route: "node", Address: "127.0.0.1", Listener: &nodepolicy.RelayListenerPlan{Route: "path", Port: uint16(port), ForwardTo: backend, Streams: true, Peer: netip.MustParseAddr("192.0.2.10"), Identity: nodepolicy.RelayIdentityPlan{ID: "generation"}}}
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
	listener.Streams, listener.ForwardTo, listener.Peer = true, target, netip.MustParseAddr("127.0.0.1")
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
	before := nodepolicy.Snapshot{Registry: "same-grants", Streams: true, Forwards: []nodepolicy.Forward{{Route: "path", Service: nodepolicy.StreamReality}, {Route: "path", UDP: true}}, Engines: []nodepolicy.Engine{{Route: "path", StreamTCP: true, RealityPort: 30000, TrojanPort: 30001, HysteriaPort: 30000}, {Route: "direct", Bind: netip.MustParseAddr("192.0.2.1"), HysteriaPort: 31000}}}
	tcp := tcpResources(before)
	if len(tcp.Forwards) != 1 || tcp.Forwards[0].Service != nodepolicy.StreamReality || tcp.Engines[0].HysteriaPort != 0 || tcp.Engines[0].RealityPort != 30000 || tcp.Engines[0].TrojanPort != 30001 || tcp.Registry != before.Registry || tcp.Engines[1] != before.Engines[1] {
		t.Fatal("UDP repair changed independent TCP or public direct resources")
	}
	if before.Engines[0].HysteriaPort != 30000 || len(before.Forwards) != 2 {
		t.Fatal("UDP repair modified the authoritative policy")
	}
}

package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestRelayPolicySwitchKeepsOpenStream(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	t.Cleanup(fixture.Close)
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	active := new(atomic.Pointer[tls.Config])
	active.Store(&tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	old := relayPolicyBackend(t, fixture.TLS.Certificates[0], 'o', false)
	next := relayPolicyBackend(t, fixture.TLS.Certificates[0], 'n', false)
	upstream := new(atomic.Pointer[string])
	upstream.Store(&old)
	relay := tcpRelay{route: "route-a", upstream: upstream, tls: active}

	open := func() net.Conn {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			front, err := listener.Accept()
			if err != nil {
				return
			}
			defer front.Close()
			relay.forward(front)
		}()
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			conn.Close()
			listener.Close()
			<-done
		})
		err = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	check := func(conn net.Conn, marker byte) {
		t.Helper()
		_, err := conn.Write([]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		_, err = io.ReadFull(conn, reply[:])
		if err != nil || reply[0] != marker {
			t.Fatalf("want upstream %q, got %q (%v)", marker, reply[0], err)
		}
	}
	connection := open()
	check(connection, 'o')

	dir := t.TempDir()
	candidate := filepath.Join(dir, "pending")
	current := filepath.Join(dir, "active")
	if err := os.WriteFile(candidate, []byte("verified snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	config := nodepolicy.Snapshot{Relay: &nodepolicy.RelayConfig{Route: "route-a", Upstream: next}}
	prepared := new(atomic.Pointer[relayPaths])
	err := applyRelayPolicy(t.Context(), config, active, upstream, prepared, candidate, current, "")
	if err != nil {
		t.Fatal(err)
	}
	check(connection, 'o')
	fresh := open()
	check(fresh, 'n')

	config.Relay.Upstream = old
	config.Relay.Prepare = &nodepolicy.RelayIdentityPlan{ID: "fixture"}
	err = applyRelayPolicy(t.Context(), config, active, upstream, prepared, candidate, current, "")
	if err == nil || *upstream.Load() != next {
		t.Fatal("identity preparation was allowed to change the active upstream")
	}

	config.Relay.Upstream = "127.0.0.1:0"
	err = applyRelayPolicy(t.Context(), config, active, upstream, prepared, candidate, current, "")
	if err == nil || *upstream.Load() != next {
		t.Fatal("invalid configuration replaced the active upstream")
	}
	check(fresh, 'n')
}

func relayPolicyBackend(t *testing.T, cert tls.Certificate, marker byte, nested bool) string {
	t.Helper()
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				var size [1]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				name := make([]byte, size[0])
				if _, err := io.ReadFull(conn, name); err != nil || string(name) != "route-a" {
					return
				}
				if nested {
					conn = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
				}
				for {
					if _, err := io.ReadFull(conn, size[:]); err != nil {
						return
					}
					if _, err := conn.Write([]byte{marker}); err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func TestPreparedSNIKeepsOldAndNewPathsReachable(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	t.Cleanup(fixture.Close)
	pool := x509.NewCertPool()
	pool.AddCert(fixture.Certificate())
	config := &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12}
	active := new(atomic.Pointer[tls.Config])
	active.Store(config)
	old := relayPolicyBackend(t, fixture.TLS.Certificates[0], 'o', true)
	next := relayPolicyBackend(t, fixture.TLS.Certificates[0], 'n', true)
	later := relayPolicyBackend(t, fixture.TLS.Certificates[0], 'l', true)
	target := new(atomic.Pointer[string])
	target.Store(&old)
	prepared := new(atomic.Pointer[relayPaths])
	relay := tcpRelay{route: "route-a", upstream: target, tls: active, prepared: prepared}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			front, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer front.Close()
				relay.forward(front)
			}()
		}
	}()
	open := func(name string) *tls.Conn {
		t.Helper()
		// In the fixture each path uses the same server certificate.
		client := &tls.Config{ServerName: name, InsecureSkipVerify: true}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", listener.Addr().String(), client)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		return conn
	}
	check := func(conn net.Conn, marker byte) {
		t.Helper()
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		_, err := io.ReadFull(conn, reply[:])
		if err != nil || reply[0] != marker {
			t.Fatalf("want upstream %q, got %q (%v)", marker, reply[0], err)
		}
	}
	existing := open("old.example.test")
	check(existing, 'o')
	publishPreparedPath(prepared, &relayPath{serverName: "new.example.test", upstream: next, tls: active})
	check(existing, 'o')
	check(open("old.example.test"), 'o')
	check(open("new.example.test"), 'n')
	publishPreparedPath(prepared, &relayPath{serverName: "later.example.test", upstream: later, tls: active})
	check(open("new.example.test"), 'n')
	check(open("later.example.test"), 'l')
}

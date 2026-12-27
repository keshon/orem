package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
)

func TestGatewayPeersRejectBeforeConnectionPoolAndReloadSignedPolicy(t *testing.T) {
	dir := t.TempDir()
	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node-active.json")
	policy := nodepolicy.InstalledPolicy{Dir: dir, Node: "exit", Key: public, Unified: true}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		transport.ServeTCP(&gatewayPeerListener{Listener: listener, policy: policy}, slots, func(conn net.Conn) {
			conn.Write([]byte("allowed"))
		})
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	check := func(allowed bool) {
		t.Helper()
		conn, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		body, err := io.ReadAll(conn)
		if allowed {
			if err != nil || string(body) != "allowed" {
				t.Fatalf("allowed peer rejected: %q %v", body, err)
			}
		} else if len(body) != 0 || len(slots) != 0 {
			t.Fatal("outsider consumed an authenticated connection slot")
		}
	}
	check(false) // Missing policy.
	snapshot := nodepolicy.Snapshot{Node: "exit", TCPPeers: []netip.Addr{netip.MustParseAddr("127.0.0.2")}}
	_, _, err = nodepolicy.UpdateSnapshot(path, snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}
	check(false)
	snapshot.TCPPeers = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	_, _, err = nodepolicy.UpdateSnapshot(path, snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	// An invalid replacement must not retain an old permissive cache.
	err = os.WriteFile(path, []byte(`{"payload":{},"signature":"invalid"}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	check(false)
	err = os.Remove(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.TCPPeers = nil
	_, _, err = nodepolicy.UpdateSnapshot(path, snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}
	check(false)
}

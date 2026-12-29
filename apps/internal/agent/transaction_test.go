package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/relay"
)

type testLinks struct {
	failure error
	up      bool
}

func (l *testLinks) Remove(context.Context) error {
	if l.failure == nil {
		l.up = false
	}
	return l.failure
}
func (l *testLinks) Apply(context.Context, nodepolicy.LinkConfig) error {
	if l.failure == nil {
		l.up = true
	}
	return l.failure
}

type testExit struct {
	prepare             func() error
	restored, committed uint64
}

func (x *testExit) Prepare(context.Context, netip.Addr, nodepolicy.Snapshot) error {
	return x.prepare()
}
func (x *testExit) Reconcile(_ context.Context, _ netip.Addr, s nodepolicy.Snapshot) error {
	if s.Version == 0 {
		return errors.New("empty reconciliation starts an exit")
	}
	x.restored = s.Version
	return nil
}
func (x *testExit) Close() error                 { x.restored = 0; return nil }
func (x *testExit) Commit(s nodepolicy.Snapshot) { x.committed = s.Version }

func freePair(t *testing.T) uint16 {
	t.Helper()
	for range 20 {
		l, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).AddrPort().Port()
		u, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", port))
		l.Close()
		if err == nil {
			u.Close()
			return port
		}
	}
	t.Fatal("no free TCP/UDP pair")
	return 0
}

func checkPair(t *testing.T, port uint16, occupied bool) {
	t.Helper()
	addr := fmt.Sprintf(":%d", port)
	tcp, err := net.Listen("tcp", addr)
	if tcp != nil {
		tcp.Close()
	}
	if (err != nil) != occupied {
		t.Fatalf("TCP %d occupied=%v: %v", port, occupied, err)
	}
	udp, err := net.ListenPacket("udp4", addr)
	if udp != nil {
		udp.Close()
	}
	if (err != nil) != occupied {
		t.Fatalf("UDP %d occupied=%v: %v", port, occupied, err)
	}
}

func TestPolicyTransaction(t *testing.T) {
	for _, scenario := range []string{"fresh", "registry", "stage", "prepare", "commit", "cancel", "success", "wireguard"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir := t.TempDir()
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			old, next := freePair(t), freePair(t)
			for old == next {
				next = freePair(t)
			}
			src := nodepolicy.Source{Dir: dir, Node: "relay", RelayRoute: "relay", Unified: true, Key: pub}
			managed, err := relay.NewManaged(src, fmt.Sprintf("%d,%d", old, next))
			if err != nil {
				t.Fatal(err)
			}
			defer managed.Close()
			x := &testExit{prepare: func() error { return nil }, restored: 99}
			links := &testLinks{}
			r := nodeRuntime{source: managed.Source(), links: links, relay: managed, exit: x}
			if src.MultiListener || !r.source.MultiListener || r.source.ListenerPorts == "" {
				t.Fatal("incorrect source capabilities")
			}
			candidate := func(port uint16, route string) nodepolicy.Candidate {
				t.Helper()
				plan := nodepolicy.RelayListenerPlan{Route: route, Port: port, ForwardTo: "127.0.0.1:17442", Identity: nodepolicy.RelayIdentityPlan{ID: route}}
				f := nodepolicy.Forward{Route: route, Bind: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), Target: netip.MustParseAddrPort("10.247.1.1:30000"), UDP: true}
				if scenario == "stage" && port == next {
					f.UDP = false
				}
				s := nodepolicy.Snapshot{Registry: route, Node: "relay", OptionalLinks: true, Relay: &nodepolicy.RelayConfig{Address: "127.0.0.1", Route: "relay", Listener: &plan}, Forwards: []nodepolicy.Forward{f}}
				if scenario == "fresh" || scenario == "wireguard" {
					s.Links = &nodepolicy.LinkConfig{Address: netip.MustParseAddr("10.247.1.2"), Port: 8443, Peers: []nodepolicy.LinkPeer{{Node: "exit", Address: netip.MustParseAddr("10.247.1.1"), Endpoint: netip.MustParseAddrPort("192.0.2.1:8443")}}}
				}
				data, _, err := nodepolicy.UpdateSnapshot(filepath.Join(dir, "signed"), s, key)
				if err != nil {
					t.Fatal(err)
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(data) }))
				defer server.Close()
				source := r.source
				source.URL, _ = url.Parse(server.URL)
				c, err := source.Fetch(ctx, server.Client(), 0)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			if scenario == "fresh" {
				links.failure = errors.New("unavailable")
				first := candidate(next, "second")
				if err := r.Apply(ctx, first, 0); !errors.Is(err, links.failure) || x.restored != 0 {
					t.Fatal("failed before exit preparation", err)
				}
				links.failure = nil
				x.restored = 99
			}
			var applied uint64
			if scenario != "fresh" {
				first := candidate(old, "first")
				if err := r.Apply(ctx, first, 0); err != nil {
					t.Fatal(err)
				}
				applied = first.Snapshot.Version
				checkPair(t, old, true)
				if scenario == "wireguard" {
					links.failure = errors.New("offline")
					if _, err := r.Restore(ctx); !errors.Is(err, links.failure) {
						t.Fatal(err)
					}
					if err := r.Apply(ctx, first, 0); !errors.Is(err, links.failure) {
						t.Fatalf("accepted policy during ongoing link failure: %v", err)
					}
					l, err := net.Listen("tcp", fmt.Sprintf(":%d", old))
					if err == nil {
						l.Close()
						t.Fatal("TCP closed after WireGuard failure")
					}
					links.failure = nil
					if err := r.Apply(ctx, first, 0); err != nil {
						t.Fatal(err)
					}
					checkPair(t, old, true)
					return
				}
			}
			second := candidate(next, "second")
			prepared := false
			x.prepare = func() error {
				prepared = true
				if scenario == "fresh" && !links.up {
					t.Fatal("candidate links not applied")
				}
				checkPair(t, next, true)
				if applied != 0 {
					checkPair(t, old, true)
				}
				switch scenario {
				case "commit":
					return os.Remove(filepath.Join(dir, "node-policy.json"))
				case "fresh", "prepare":
					return errors.New("exit unavailable")
				case "cancel":
					cancel()
				}
				return nil
			}
			if scenario == "registry" {
				path := filepath.Join(dir, "users")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := r.Apply(ctx, second, applied); err != nil {
					t.Fatal(err)
				}
				for i := range 2 {
					if i == 1 {
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
					}
					if version, err := r.Restore(ctx); err != nil || version != second.Snapshot.Version {
						t.Fatal(version, err)
					}
					checkPair(t, next, true)
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != second.Snapshot.Registry {
					t.Fatal("users not repaired", err)
				}
				return
			}
			err = r.Apply(ctx, second, applied)
			if scenario == "fresh" && (links.up || r.activeLinks != nil || r.linksReady) {
				t.Fatal("candidate links retained after failed first policy")
			}
			if prepared != (scenario != "stage") {
				t.Fatalf("unexpected preparation, err=%v", err)
			}
			if scenario == "success" {
				if err != nil || x.committed != second.Snapshot.Version {
					t.Fatalf("commit: %v", err)
				}
				checkPair(t, old, false)
				checkPair(t, next, true)
				x.prepare = func() error { t.Fatal("repeated policy prepared again"); return nil }
				if err = r.Apply(ctx, second, x.committed); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || x.restored != applied || x.committed != applied {
				t.Fatalf("rollback: %+v %v", x, err)
			}
			checkPair(t, next, false)
			if scenario == "cancel" {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation: %v", err)
				}
				// Agent shutdown closes the previous listeners as well.
				managed.Close()
				checkPair(t, old, false)
			} else {
				checkPair(t, old, applied != 0)
			}
			saved, err := nodepolicy.ReadVerified(filepath.Join(dir, "node-active.json"), src.Node, pub)
			if applied == 0 && !errors.Is(err, os.ErrNotExist) || applied != 0 && (err != nil || saved.Version != applied) {
				t.Fatalf("active policy: %d %v", saved.Version, err)
			}
		})
	}
}

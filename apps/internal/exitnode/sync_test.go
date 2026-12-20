package exitnode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestPolicySyncRetainsLastAppliedRegistry(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const node = "exit-b"
	const token = "test-dedicated-token-for-one-exit"
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "policy.json")
	publish := func(version uint64, registry string) {
		t.Helper()
		data, err := nodepolicy.Sign(node, version, []byte(registry), private)
		if err != nil {
			t.Fatal(err)
		}
		err = nodepolicy.WritePrivate(path, data)
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "users"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	server := httptest.NewTLSServer(policyHandler(path, token))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	publish(1, "lab:user:password:enabled:2026-12-01:feed-secret:direct\n")
	source := nodepolicy.Source{URL: endpoint, Token: token, Dir: dir, Node: node, Key: public}
	fetch := func(applied uint64) (nodepolicy.Snapshot, error) {
		candidate, err := source.Fetch(ctx, server.Client(), applied)
		if err != nil {
			return nodepolicy.Snapshot{}, err
		}
		return source.Install(candidate)
	}
	snapshot, err := fetch(0)
	if err != nil || snapshot.Version != 1 || strings.Contains(read(), "feed-secret") {
		t.Fatalf("initial policy: version %d, error %v", snapshot.Version, err)
	}

	publish(2, "lab:user:password:disabled:2026-12-01:feed-secret:direct\n")
	snapshot, err = fetch(1)
	if err != nil || snapshot.Version != 2 || !strings.Contains(read(), ":disabled:") {
		t.Fatalf("revoked policy: version %d, error %v", snapshot.Version, err)
	}
	publish(1, "lab:user:password:enabled:2026-12-01::direct\n")
	_, err = fetch(2)
	if err == nil || !strings.Contains(read(), ":disabled:") {
		t.Fatal("older policy reopened access")
	}
	source.Token = "wrong-token"
	_, err = fetch(2)
	if err == nil || !strings.Contains(read(), ":disabled:") {
		t.Fatal("unauthorized policy request changed the registry")
	}
	err = os.Remove(filepath.Join(dir, "users"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err = nodepolicy.Restore(dir, node, public)
	if err != nil || snapshot.Version != 2 || !strings.Contains(read(), ":disabled:") {
		t.Fatalf("failed to restore policy without master: %d %v", snapshot.Version, err)
	}
}

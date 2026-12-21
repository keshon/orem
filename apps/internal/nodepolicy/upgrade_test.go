package nodepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedUpgradeChangesPolicyVersion(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy")
	snapshot := Snapshot{Node: "relay"}
	_, initial, err := UpdateSnapshot(path, snapshot, private)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Upgrade = &Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64)}
	raw, next, err := UpdateSnapshot(path, snapshot, private)
	if err != nil || next <= initial {
		t.Fatalf("upgrade not published: %d %v", next, err)
	}
	verified, err := verify(raw, snapshot.Node, public)
	if err != nil || verified.Upgrade == nil || *verified.Upgrade != *snapshot.Upgrade {
		t.Fatalf("invalid signed upgrade: %v", err)
	}
	snapshot.Upgrade.Digest = "sha256:" + strings.Repeat("d", 64)
	_, changed, err := UpdateSnapshot(path, snapshot, private)
	if err != nil || changed <= next {
		t.Fatal("changed digest did not advance policy", err)
	}
	snapshot.Upgrade.Version = "../../latest"
	if _, _, err = UpdateSnapshot(path, snapshot, private); err == nil {
		t.Fatal("invalid target accepted")
	}
}

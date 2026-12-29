package nodepolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestUnifiedPolicyPublication(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "node-enrolled"), []byte("identity"), 0600); err != nil {
		t.Fatal(err)
	}
	source := Source{Dir: dir, Node: "exit-a", Key: public, Unified: true}
	reader := InstalledPolicy{Dir: dir, Node: source.Node, Key: public, Unified: true}
	candidate := func(version uint64, registry string) Candidate {
		t.Helper()
		signed, err := Sign(source.Node, version, []byte(registry), private)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := verify(signed, source.Node, public)
		if err != nil {
			t.Fatal(err)
		}
		return Candidate{Snapshot: snapshot, signed: signed}
	}

	old := candidate(1, "old registry")
	if _, err := source.Install(old); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Read(); err == nil {
		t.Fatal("an unconfirmed first policy is visible to the authorizer")
	}
	if err := source.Commit(old); err != nil {
		t.Fatal(err)
	}
	if err := WriteRegistry(dir, old.Snapshot); err != nil {
		t.Fatal(err)
	}
	newer := candidate(2, "new registry")
	if _, err := source.Install(newer); err != nil {
		t.Fatal(err)
	}
	// Simulate a process crash after persisting the desired revision.
	saved, err := reader.Read()
	if err != nil || saved.Version != 1 || saved.Registry != old.Snapshot.Registry {
		t.Fatalf("unapplied policy leaked into local access rules: %v", err)
	}
	registry, err := os.ReadFile(filepath.Join(dir, "users"))
	if err != nil || string(registry) != old.Snapshot.Registry {
		t.Fatal("staging changed the registry export")
	}
	if err := source.Commit(old); err == nil {
		t.Fatal("superseded candidate could be committed")
	}
	if err := source.Commit(newer); err != nil {
		t.Fatal(err)
	}
	saved, err = reader.Read()
	if err != nil || saved.Version != 2 || saved.Registry != newer.Snapshot.Registry {
		t.Fatal("committed snapshot was not published")
	}
}

func TestRecoverSnapshotBeyondNodeHighWater(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy")
	snapshot := Snapshot{Node: "exit-a", Registry: "restored accounts"}
	_, version, err := UpdateSnapshot(path, snapshot, private)
	if err != nil || version != 1 {
		t.Fatal("initial version failed", err)
	}
	newer, err := Sign(snapshot.Node, 10, []byte("later registry"), private)
	if err != nil {
		t.Fatal(err)
	}
	data, version, err := RecoverSnapshot(path, snapshot, private, 10, Digest(newer))
	if err != nil || version != 11 {
		t.Fatal("restored controller did not advance beyond the node", err)
	}
	verified, err := verify(data, snapshot.Node, public)
	if err != nil || verified.Registry != snapshot.Registry {
		t.Fatal("restored policy was not signed correctly", err)
	}
	_, version, err = RecoverSnapshot(path, snapshot, private, 11, Digest(data))
	if err != nil || version != 11 {
		t.Fatal("identical acknowledged recovery created another version", err)
	}
}

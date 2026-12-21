package nodeinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
)

func TestFailedReleaseRestoresPreviousAndKeepsState(t *testing.T) {
	dir := t.TempDir()
	journal := filepath.Join(dir, "release-pending.json")
	registration := filepath.Join(dir, "registration.json")
	state := filepath.Join(dir, "node-token")
	for path, contents := range map[string]string{journal: "pending", registration: "registration", state: "token"} {
		err := os.WriteFile(path, []byte(contents), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	failure := errors.New("readiness failed")
	restored := false
	err := finishRelease(journal, "old-release", failure, func(target string) error {
		restored = target == "old-release"
		return nil
	})
	if !errors.Is(err, failure) || !restored {
		t.Fatal("failed activation did not invoke rollback", err)
	}
	if _, err = os.Stat(journal); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rollback journal not cleared", err)
	}
	for path, expected := range map[string]string{registration: "registration", state: "token"} {
		contents, err := os.ReadFile(path)
		if err != nil || string(contents) != expected {
			t.Fatal("persistent state changed", err)
		}
	}
	if err = os.WriteFile(journal, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	err = finishRelease(journal, "old-release", failure, func(string) error { return errors.New("restart failed") })
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if _, err = os.Stat(journal); err != nil {
		t.Fatal("lost recovery journal", err)
	}
}

func TestUpgradePreservesFormattedEnrolledRegistration(t *testing.T) {
	dir := t.TempDir()
	registration := nodes.Registration{ID: "exit", StateDir: dir, Token: "original-token", WebUpstream: "https://site.example.com"}
	path := filepath.Join(dir, "registration.json")
	formatted, err := json.MarshalIndent(registration, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(path, formatted, 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(dir, "node-enrolled"), []byte("enrolled"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := preserveRegistration(path, canonical, registration)
	if err != nil || changed {
		t.Fatalf("existing enrollment refused: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != string(formatted) {
		t.Fatal("registration was rewritten", err)
	}
	registration.Token = "different-token"
	canonical, err = json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = preserveRegistration(path, canonical, registration); err == nil {
		t.Fatal("enrolled token replacement accepted")
	}
}

func TestCompletedUpgradeIsNotReplayedAfterControllerRestore(t *testing.T) {
	dir := t.TempDir()
	registration := nodes.Registration{ID: "exit", StateDir: dir}
	target := nodepolicy.Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64)}
	receipts := filepath.Join(dir, "upgrade-results")
	err := os.Mkdir(receipts, 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(receipts, target.ID), []byte("ok"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = ScheduleUpgrade(context.Background(), registration, target.Version, target)
	if err != nil || UpgradeStatus(registration) != target.ID+":ok" {
		t.Fatalf("completed receipt not recovered: %v", err)
	}
	err = ScheduleUpgrade(context.Background(), registration, strings.Repeat("d", 40), target)
	if err != nil || UpgradeStatus(registration) != target.ID+":failed" {
		t.Fatalf("obsolete target was not rejected: %v", err)
	}
}

func TestUpgradeRejectsForeignRepository(t *testing.T) {
	registration := nodes.Registration{ID: "exit", StateDir: t.TempDir(), UpgradeRepository: "registry.example.com/orem/node"}
	target := nodepolicy.Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64), Repository: "docker.io/example/orem-node"}
	err := ScheduleUpgrade(context.Background(), registration, "dev", target)
	if err != nil || UpgradeStatus(registration) != target.ID+":failed" {
		t.Fatalf("foreign repository was not rejected: %v", err)
	}
}

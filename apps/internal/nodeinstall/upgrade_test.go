package nodeinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
)

func TestFailedReleaseRestoresPreviousAndKeepsState(t *testing.T) {
	dir := t.TempDir()
	journal := filepath.Join(dir, "release-pending.json")
	reg := filepath.Join(dir, "registration.json")
	state := filepath.Join(dir, "node-token")
	for path, contents := range map[string]string{journal: "pending", reg: "registration", state: "token"} {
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
	for path, expected := range map[string]string{reg: "registration", state: "token"} {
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
	reg := registration.Config{ID: "exit", StateDir: dir, Token: "original-token", WebUpstream: "https://site.example.com"}
	path := filepath.Join(dir, "registration.json")
	formatted, err := json.MarshalIndent(reg, "", "  ")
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
	canonical, err := json.Marshal(reg)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := preserveRegistration(path, canonical, reg)
	if err != nil || changed {
		t.Fatalf("existing enrollment refused: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != string(formatted) {
		t.Fatal("registration was rewritten", err)
	}
	reg.Token = "different-token"
	canonical, err = json.Marshal(reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = preserveRegistration(path, canonical, reg); err == nil {
		t.Fatal("enrolled token replacement accepted")
	}
}

func TestCompletedUpgradeIsNotReplayedAfterControllerRestore(t *testing.T) {
	dir := t.TempDir()
	reg := registration.Config{ID: "exit", StateDir: dir}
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
	err = ScheduleUpgrade(context.Background(), reg, target.Version, target)
	if err != nil || UpgradeStatus(reg) != target.ID+":ok" {
		t.Fatalf("completed receipt not recovered: %v", err)
	}
	err = ScheduleUpgrade(context.Background(), reg, strings.Repeat("d", 40), target)
	if err != nil || UpgradeStatus(reg) != target.ID+":failed" {
		t.Fatalf("obsolete target was not rejected: %v", err)
	}
}

func TestUpgradeRejectsForeignRepository(t *testing.T) {
	reg := registration.Config{ID: "exit", StateDir: t.TempDir(), UpgradeRepository: "registry.example.com/orem/node"}
	target := nodepolicy.Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64), Repository: "docker.io/example/orem-node"}
	err := ScheduleUpgrade(context.Background(), reg, "dev", target)
	if err != nil || UpgradeStatus(reg) != target.ID+":failed" {
		t.Fatalf("foreign repository was not rejected: %v", err)
	}
}

func TestJournalFailureRollsBackAndRetainsFailedRecovery(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "release-pending.json")
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(journal, "blocked"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	tlsFailure := errors.New("restored exit TLS unavailable")
	err := finishRelease(journal, "previous", nil, func(target string) error {
		if target != "previous" {
			t.Fatal(target)
		}
		return tlsFailure
	})
	if !errors.Is(err, tlsFailure) || !strings.Contains(err.Error(), "finalize release") {
		t.Fatal(err)
	}
	if _, err := os.Stat(journal); err != nil {
		t.Fatal(err)
	}
}

func TestRollbackRequiresExitIngress(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, host := range []string{"", "exit.example.com"} {
		dir := t.TempDir()
		journal := filepath.Join(dir, "release-pending.json")
		if err := os.WriteFile(journal, []byte("pending"), 0600); err != nil {
			t.Fatal(err)
		}
		reg := registration.Config{StateDir: dir, ExitHost: host}
		failure := errors.New("activation failed")
		err := finishRelease(journal, "previous", failure, func(string) error {
			return waitIngress(ctx, reg, ingress.Config{})
		})
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
		_, statErr := os.Stat(journal)
		if host == "" && !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("relay requires TLS")
		}
		if host != "" && (statErr != nil || !strings.Contains(err.Error(), "TLS certificate")) {
			t.Fatal("unverified exit rollback", err)
		}
	}
}

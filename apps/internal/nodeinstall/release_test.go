package nodeinstall

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReleaseSwitchAndRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux installation")
	}
	dir := t.TempDir()
	installer := filepath.Join(t.TempDir(), "node")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(installer, []byte(value), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write("first release")
	first, err := stageRelease(dir, installer, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := switchRelease(dir, first); err != nil {
		t.Fatal(err)
	}
	write("second release")
	second, err := stageRelease(dir, installer, false, nil)
	if err != nil || second == first {
		t.Fatal("changed binary did not produce a new release", err)
	}
	if got, err := currentRelease(dir, false, nil); err != nil || got != first {
		t.Fatal("staging changed the active release", err)
	}
	if err := switchRelease(dir, second); err != nil {
		t.Fatal(err)
	}
	if got, err := currentRelease(dir, false, nil); err != nil || got != second {
		t.Fatal("new release was not activated", err)
	}
	if err := switchRelease(dir, first); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "orem-node"))
	if err != nil || string(raw) != "first release" {
		t.Fatal("rollback did not restore the previous executable", err)
	}
}

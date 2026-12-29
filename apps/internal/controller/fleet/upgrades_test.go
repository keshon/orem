package fleet

import (
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestSequentialUpgradeQueue(t *testing.T) {
	dir := t.TempDir()
	target := nodepolicy.Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64)}

	err := SaveUpgrades(dir, UpgradeQueue{Target: target, Nodes: []string{"relay", "exit", "master"}})
	if err != nil {
		t.Fatal(err)
	}
	record := Record{UpgradeCapable: true, SoftwareVersion: target.Version}
	check := func(id, receipt string, expected bool) {
		t.Helper()
		plan, err := UpgradePolicy(dir, id, record, receipt)
		if err != nil || (plan != nil) != expected {
			t.Fatalf("%s: %v %v", id, plan, err)
		}
		if plan != nil && *plan != target {
			t.Fatal("incorrect upgrade target")
		}
	}
	check("exit", target.ID+":ok", false)
	check("relay", "", true)
	check("relay", target.ID+":ok", false)

	check("master", "", false)
	check("exit", "", true)
	check("exit", target.ID+":failed", false)
	check("master", "", false)
	queue, err := LoadUpgrades(dir)
	if err != nil || !queue.Failed || queue.Completed != 1 {
		t.Fatalf("queue: %+v %v", queue, err)
	}
}

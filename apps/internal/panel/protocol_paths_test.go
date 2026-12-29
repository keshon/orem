package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestProtocolSwitchesPendingUntilAcknowledged(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	const node = "exit-b"
	policy := &policyService{dir: dir, registry: filepath.Join(dir, "users"), key: key, seen: map[string]time.Time{node: time.Now()}}
	engine := nodepolicy.Engine{Route: "direct", HysteriaPort: 30000}
	err = routing.SavePaths(policy.dir, map[string]routing.HysteriaPath{
		"direct": {Route: "direct", Exit: node, Nodes: []string{node}, Engine: engine},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, node+".policy")
	publish := func(engines []nodepolicy.Engine) uint64 {
		t.Helper()
		_, version, err := nodepolicy.UpdateSnapshot(path, nodepolicy.Snapshot{Node: node, Engines: engines}, key)
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	register := func(applied, published uint64, supportsSwitches bool) {
		t.Helper()
		record := fleet.Record{Node: &fleet.Node{ExitHost: "exit.example.com"}, Applied: applied, Published: published, Protocols: true, ProtocolSwitches: supportsSwitches}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(fleet.RecordPath(policy.dir, node), raw, 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(pending, upgrade bool) {
		t.Helper()
		statuses, err := policy.statuses()
		if err != nil || len(statuses) != 1 || statuses[0].ProtocolPending != pending || statuses[0].ProtocolUpgrade != upgrade {
			t.Fatalf("protocol status: %+v, error %v", statuses, err)
		}
	}
	version := publish([]nodepolicy.Engine{engine})
	register(version, version, false)
	check(false, false)
	err = os.WriteFile(filepath.Join(dir, "routes.conf"), []byte("# disabled-protocols hysteria2\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	check(true, true)
	_, engines, err := policy.protocolPolicy(node)
	if err != nil || len(engines) != 0 {
		t.Fatal("controller did not remove the disabled port")
	}
	next := publish(engines)
	register(version, next, true)
	check(true, false)
	register(next, next, true)
	check(false, false)
	delete(policy.seen, node)
	check(true, false)
}

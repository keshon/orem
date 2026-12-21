package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestSequentialUpgradeQueue(t *testing.T) {
	dir := t.TempDir()
	target := nodepolicy.Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64)}
	p := &exitPolicies{dir: dir}
	err := p.saveUpgrades(upgradeQueue{Target: target, Nodes: []string{"relay", "exit", "master"}})
	if err != nil {
		t.Fatal(err)
	}
	record := registeredExit{UpgradeCapable: true, SoftwareVersion: target.Version}
	check := func(id, receipt string, expected bool) {
		t.Helper()
		plan, err := p.upgradePolicy(id, record, receipt)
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
	p = &exitPolicies{dir: dir} // controller restart
	check("master", "", false)
	check("exit", "", true)
	check("exit", target.ID+":failed", false)
	check("master", "", false)
	queue, err := p.loadUpgrades()
	if err != nil || !queue.Failed || queue.Completed != 1 {
		t.Fatalf("queue: %+v %v", queue, err)
	}
}

func TestStartUpgradeQueueRequiresReadyNodesAndOrdersMasterLast(t *testing.T) {
	p := &exitPolicies{dir: t.TempDir(), publicHost: "master.example.com", seen: make(map[string]time.Time)}
	for id, host := range map[string]string{"a-master": "master.example.com", "z-relay": "", "b-exit": "exit.example.com"} {
		p.seen[id] = time.Now()
		record := registeredExit{Node: &registeredNode{ExitHost: host}, Applied: 1, Published: 1, UpgradeCapable: true}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		err = nodepolicy.WritePrivate(p.registration(id), raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	body := `{"version":"` + strings.Repeat("a", 40) + `","digest":"sha256:` + strings.Repeat("b", 64) + `","nodes":["a-master","z-relay","b-exit"]}`
	request := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		p.startUpgrades(w, httptest.NewRequest(http.MethodPost, "/setup/upgrades", strings.NewReader(body)))
		return w
	}
	delete(p.seen, "z-relay")
	if w := request(); w.Code != http.StatusConflict {
		t.Fatalf("offline node accepted: %d", w.Code)
	}
	p.seen["z-relay"] = time.Now()
	if w := request(); w.Code != http.StatusAccepted {
		t.Fatalf("queue rejected: %d %s", w.Code, w.Body)
	}
	queue, err := p.loadUpgrades()
	if err != nil || strings.Join(queue.Nodes, ",") != "b-exit,z-relay,a-master" {
		t.Fatalf("queue: %+v %v", queue, err)
	}
	if w := request(); w.Code != http.StatusConflict {
		t.Fatalf("concurrent queue accepted: %d", w.Code)
	}
	wrong := registeredExit{UpgradeCapable: true, SoftwareVersion: strings.Repeat("c", 40)}
	plan, err := p.upgradePolicy("b-exit", wrong, queue.Target.ID+":ok")
	if err != nil || plan == nil {
		t.Fatalf("wrong version advanced queue: %v", err)
	}
}

func TestCustomRepositoryRequiresCompatibleAgent(t *testing.T) {
	repository := "registry.example.com/orem/node"
	p := &exitPolicies{dir: t.TempDir(), releaseRepository: repository, seen: map[string]time.Time{"relay": time.Now()}}
	record := registeredExit{Node: &registeredNode{}, UpgradeCapable: true, Applied: 1, Published: 1}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err = nodepolicy.WritePrivate(p.registration("relay"), raw); err != nil {
			t.Fatal(err)
		}
	}
	start := func() *httptest.ResponseRecorder {
		t.Helper()
		body := `{"version":"` + strings.Repeat("a", 40) + `","digest":"sha256:` + strings.Repeat("b", 64) + `","nodes":["relay"]}`
		w := httptest.NewRecorder()
		p.startUpgrades(w, httptest.NewRequest(http.MethodPost, "/setup/upgrades", strings.NewReader(body)))
		return w
	}
	save()
	if w := start(); w.Code != http.StatusConflict {
		t.Fatalf("legacy GHCR agent accepted: %d", w.Code)
	}
	record.UpgradeRepository = repository
	save()
	if w := start(); w.Code != http.StatusAccepted {
		t.Fatalf("custom repository rejected: %d %s", w.Code, w.Body)
	}
	plan, err := p.upgradePolicy("relay", record, "")
	if err != nil || plan == nil || plan.Repository != repository {
		t.Fatalf("signed plan does not pin repository: %+v %v", plan, err)
	}
}

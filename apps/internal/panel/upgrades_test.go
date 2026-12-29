package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestStartUpgradeQueueRequiresReadyNodesAndOrdersMasterLast(t *testing.T) {
	p := &policyService{dir: t.TempDir(), publicHost: "master.example.com", seen: make(map[string]time.Time)}
	for id, host := range map[string]string{"a-master": "master.example.com", "z-relay": "", "b-exit": "exit.example.com"} {
		p.seen[id] = time.Now()
		record := fleet.Record{Node: &fleet.Node{ExitHost: host}, Applied: 1, Published: 1, UpgradeCapable: true}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw)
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
	queue, err := fleet.LoadUpgrades(p.dir)
	if err != nil || strings.Join(queue.Nodes, ",") != "b-exit,z-relay,a-master" {
		t.Fatalf("queue: %+v %v", queue, err)
	}
	if w := request(); w.Code != http.StatusConflict {
		t.Fatalf("concurrent queue accepted: %d", w.Code)
	}
	wrong := fleet.Record{UpgradeCapable: true, SoftwareVersion: strings.Repeat("c", 40)}
	plan, err := fleet.UpgradePolicy(p.dir, "b-exit", wrong, queue.Target.ID+":ok")
	if err != nil || plan == nil {
		t.Fatalf("wrong version advanced queue: %v", err)
	}
}

func TestCustomRepositoryRequiresCompatibleAgent(t *testing.T) {
	repository := "registry.example.com/orem/node"
	p := &policyService{dir: t.TempDir(), releaseRepository: repository, seen: map[string]time.Time{"relay": time.Now()}}
	record := fleet.Record{Node: &fleet.Node{}, UpgradeCapable: true, Applied: 1, Published: 1}
	save := func() {
		t.Helper()
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "relay"), raw); err != nil {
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
	plan, err := fleet.UpgradePolicy(p.dir, "relay", record, "")
	if err != nil || plan == nil || plan.Repository != repository {
		t.Fatalf("signed plan does not pin repository: %+v %v", plan, err)
	}
}

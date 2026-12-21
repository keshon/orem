package panel

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type upgradeQueue struct {
	Target    nodepolicy.Upgrade `json:"target"`
	Nodes     []string           `json:"nodes"`
	Completed int                `json:"completed"`
	Failed    bool               `json:"failed"`
	Waiting   bool               `json:"waiting,omitempty"`
}

func (q upgradeQueue) active() bool { return !q.Failed && q.Completed < len(q.Nodes) }

func (p *exitPolicies) loadUpgrades() (upgradeQueue, error) {
	var queue upgradeQueue
	raw, err := os.ReadFile(filepath.Join(p.dir, "upgrades.json"))
	if errors.Is(err, os.ErrNotExist) {
		return queue, nil
	}
	if err != nil {
		return queue, err
	}
	err = json.Unmarshal(raw, &queue)
	if err != nil || !queue.Target.Valid() || queue.Completed < 0 || queue.Completed > len(queue.Nodes) {
		return upgradeQueue{}, errors.New("invalid saved upgrade queue")
	}
	return queue, nil
}

func (p *exitPolicies) saveUpgrades(queue upgradeQueue) error {
	raw, err := json.Marshal(queue)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(p.dir, "upgrades.json"), raw)
}

func (p *exitPolicies) getUpgrades(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	queue, err := p.loadUpgrades()
	if err != nil {
		http.Error(w, "Upgrade queue unavailable.", http.StatusServiceUnavailable)
		return
	}
	queue.Waiting = queue.active() && !p.online(queue.Nodes[queue.Completed])
	writeJSON(w, http.StatusOK, queue)
}

func (p *exitPolicies) startUpgrades(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Version string   `json:"version"`
		Digest  string   `json:"digest"`
		Nodes   []string `json:"nodes"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&request)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !nodepolicy.ValidVersion(request.Version) || !nodepolicy.ValidDigest(request.Digest) || len(request.Nodes) == 0 {
		http.Error(w, "Provide a commit SHA, image digest and nodes.", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	previous, err := p.loadUpgrades()
	if err != nil || previous.active() {
		http.Error(w, "An upgrade is already active or the queue is unavailable.", http.StatusConflict)
		return
	}
	seen := make(map[string]bool)
	masters := make(map[string]bool)
	for _, id := range request.Nodes {
		if !exitID.MatchString(id) || seen[id] {
			http.Error(w, "Invalid or duplicate node.", http.StatusBadRequest)
			return
		}
		seen[id] = true
		record, err := p.load(id)
		if err != nil || record.Node == nil || !record.UpgradeCapable || nodepolicy.NodeRepository(record.UpgradeRepository) != nodepolicy.NodeRepository(p.releaseRepository) || !p.online(id) || record.Applied != record.Published {
			http.Error(w, "All selected nodes must support upgrades and have an applied policy.", http.StatusConflict)
			return
		}
		masters[id] = record.Node.ExitHost != "" && record.Node.ExitHost == p.publicHost
	}
	// Keep an adopted master last so its ingress remains available during other updates.
	slices.SortStableFunc(request.Nodes, func(a, b string) int {
		masterA, masterB := masters[a], masters[b]
		if masterA == masterB {
			return strings.Compare(a, b)
		}
		if masterA {
			return 1
		}
		return -1
	})
	var random [16]byte
	_, err = rand.Read(random[:])
	if err != nil {
		http.Error(w, "Could not create upgrade.", http.StatusInternalServerError)
		return
	}
	queue := upgradeQueue{Target: nodepolicy.Upgrade{ID: hex.EncodeToString(random[:]), Version: request.Version, Digest: request.Digest, Repository: p.releaseRepository}, Nodes: request.Nodes}
	err = p.saveUpgrades(queue)
	if err != nil {
		http.Error(w, "Could not save upgrade queue.", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusAccepted, queue)
}

// Only the currently selected node receives the signed instruction. A failed
// activation halts the queue and other polls cannot advance it.
func (p *exitPolicies) upgradePolicy(id string, record registeredExit, receipt string) (*nodepolicy.Upgrade, error) {
	queue, err := p.loadUpgrades()
	if err != nil || !queue.active() || queue.Nodes[queue.Completed] != id {
		return nil, err
	}
	if receipt == queue.Target.ID+":failed" {
		queue.Failed = true
		return nil, p.saveUpgrades(queue)
	}
	if receipt == queue.Target.ID+":ok" && record.SoftwareVersion == queue.Target.Version && record.Applied == record.Published {
		queue.Completed++
		return nil, p.saveUpgrades(queue)
	}
	if !record.UpgradeCapable || nodepolicy.NodeRepository(record.UpgradeRepository) != nodepolicy.NodeRepository(queue.Target.Repository) {
		queue.Failed = true
		return nil, p.saveUpgrades(queue)
	}
	return &queue.Target, nil
}

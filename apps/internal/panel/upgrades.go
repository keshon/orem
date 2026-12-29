package panel

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func (p *policyService) getUpgrades(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	queue, err := fleet.LoadUpgrades(p.dir)
	if err != nil {
		http.Error(w, "Upgrade queue unavailable.", http.StatusServiceUnavailable)
		return
	}
	queue.Waiting = queue.Active() && !p.online(queue.Nodes[queue.Completed])
	writeJSON(w, http.StatusOK, queue)
}

func (p *policyService) startUpgrades(w http.ResponseWriter, r *http.Request) {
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
	previous, err := fleet.LoadUpgrades(p.dir)
	if err != nil || previous.Active() {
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
		record, err := fleet.Load(p.dir, id)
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
	queue := fleet.UpgradeQueue{Target: nodepolicy.Upgrade{ID: hex.EncodeToString(random[:]), Version: request.Version, Digest: request.Digest, Repository: p.releaseRepository}, Nodes: request.Nodes}
	err = fleet.SaveUpgrades(p.dir, queue)
	if err != nil {
		http.Error(w, "Could not save upgrade queue.", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusAccepted, queue)
}

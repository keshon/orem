package fleet

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type UpgradeQueue struct {
	Target    nodepolicy.Upgrade `json:"target"`
	Nodes     []string           `json:"nodes"`
	Completed int                `json:"completed"`
	Failed    bool               `json:"failed"`
	Waiting   bool               `json:"waiting,omitempty"`
}

func (q UpgradeQueue) Active() bool { return !q.Failed && q.Completed < len(q.Nodes) }

func LoadUpgrades(dir string) (UpgradeQueue, error) {
	var queue UpgradeQueue
	raw, err := os.ReadFile(filepath.Join(dir, "upgrades.json"))
	if errors.Is(err, os.ErrNotExist) {
		return queue, nil
	}
	if err != nil {
		return queue, err
	}
	err = json.Unmarshal(raw, &queue)
	if err != nil || !queue.Target.Valid() || queue.Completed < 0 || queue.Completed > len(queue.Nodes) {
		return UpgradeQueue{}, errors.New("invalid saved upgrade queue")
	}
	return queue, nil
}

func SaveUpgrades(dir string, queue UpgradeQueue) error {
	raw, err := json.Marshal(queue)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(dir, "upgrades.json"), raw)
}

// Only the currently selected node receives the signed instruction. A failed
// activation halts the queue and other polls cannot advance it.
func UpgradePolicy(dir string, id string, record Record, receipt string) (*nodepolicy.Upgrade, error) {
	queue, err := LoadUpgrades(dir)
	if err != nil || !queue.Active() || queue.Nodes[queue.Completed] != id {
		return nil, err
	}
	if receipt == queue.Target.ID+":failed" {
		queue.Failed = true
		return nil, SaveUpgrades(dir, queue)
	}
	if receipt == queue.Target.ID+":ok" && record.SoftwareVersion == queue.Target.Version && record.Applied == record.Published {
		queue.Completed++
		return nil, SaveUpgrades(dir, queue)
	}
	if !record.UpgradeCapable || nodepolicy.NodeRepository(record.UpgradeRepository) != nodepolicy.NodeRepository(queue.Target.Repository) {
		queue.Failed = true
		return nil, SaveUpgrades(dir, queue)
	}
	return &queue.Target, nil
}

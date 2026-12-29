package panel

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func (p *policyService) retirements() (map[string]string, error) {
	records := make(map[string]string)
	raw, err := os.ReadFile(filepath.Join(p.dir, "retirements.json"))
	if errors.Is(err, os.ErrNotExist) {
		return records, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &records)
	if records == nil {
		records = make(map[string]string)
	}
	return records, err
}

func (p *policyService) saveRetirements(records map[string]string) error {
	raw, err := json.Marshal(records)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(p.dir, "retirements.json"), raw)
}

// Record the issuer retirement before releasing a superseded path. All callers
// hold the policy lock, so recovery after a failed write is idempotent.
func (p *policyService) recordRetirement(route, exit string) error {
	records, err := p.retirements()
	if err != nil {
		return err
	}
	if records[route] == exit {
		return nil
	}
	records[route] = exit
	return p.saveRetirements(records)
}

// A node must acknowledge the policy that removes a generation before its
// issuer can retire the enrolled key. Keep the network request outside the lock.
func (p *policyService) scheduleRetirements(record fleet.Record, snapshot nodepolicy.Snapshot) {
	if record.Node == nil || record.Node.ExitHost == "" || record.RelayControl == "" {
		return
	}
	records, err := p.retirements()
	if err != nil {
		log.Printf("read pending relay retirements: %v", err)
		return
	}
	if p.retiring == nil {
		p.retiring = make(map[string]bool)
	}
	for route, exit := range records {
		if exit != snapshot.Node || p.retiring[route] || slices.Contains(snapshot.RelayRoutes, route) {
			continue
		}
		p.retiring[route] = true
		target := relayExit{host: record.Node.ExitHost, controlToken: record.RelayControl}
		go p.retireGeneration(target, route, exit)
	}
}

func (p *policyService) retireGeneration(target relayExit, route, exit string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	err := target.control(ctx, http.MethodPost, "retire", route, &struct{}{})
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.retiring, route)
	if err != nil {
		log.Printf("retire relay generation %s: %v", route, err)
		return
	}
	records, err := p.retirements()
	if err == nil && records[route] == exit {
		delete(records, route)
		err = p.saveRetirements(records)
	}
	if err != nil {
		log.Printf("save retired relay generation %s: %v", route, err)
	}
}

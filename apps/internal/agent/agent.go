// Package agent coordinates policy restoration, reconciliation and acknowledgements.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// Runtime owns local resources and returns success only after applying a policy.
type Runtime interface {
	Restore(context.Context) (uint64, error)
	Apply(context.Context, nodepolicy.Candidate, uint64) error
}

func Run(ctx context.Context, source nodepolicy.Source, runtime Runtime, interval time.Duration) {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	defer client.CloseIdleConnections()
	run(ctx, source, runtime, interval, client)
}

func run(ctx context.Context, source nodepolicy.Source, runtime Runtime, interval time.Duration, client *http.Client) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		// Repair local resources even when no controller is reachable. The
		// acknowledgement describes the state restored during this iteration.
		applied, err := runtime.Restore(ctx)
		if err != nil {
			log.Printf("restore policy for %s: %v", source.Node, err)
			applied = 0
		}
		reportReadiness(source, applied)
		candidate, err := source.Fetch(ctx, client, applied)
		if err == nil {
			err = runtime.Apply(ctx, candidate, applied)
		}
		if err != nil {
			log.Printf("sync policy for %s: %v", source.Node, err)
			timer.Reset(interval)
			continue
		}
		if candidate.Snapshot.Upgrade != nil && source.ScheduleUpgrade != nil {
			err = source.ScheduleUpgrade(ctx, *candidate.Snapshot.Upgrade)
			if err != nil {
				log.Printf("schedule node upgrade: %v", err)
			}
		}
		if candidate.Snapshot.Version > applied {
			reportReadiness(source, candidate.Snapshot.Version)
			timer.Reset(0)
			continue
		}
		timer.Reset(interval)
	}
}

func reportReadiness(source nodepolicy.Source, version uint64) {
	if !source.Unified {
		return
	}
	path := filepath.Join(source.Dir, "node-ready")
	if version == 0 {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("clear node readiness: %v", err)
		}
		return
	}
	value := fmt.Sprintf("%d:%d\n", os.Getpid(), version)
	raw, err := os.ReadFile(path)
	if err == nil && string(raw) == value {
		return
	}
	if err := nodepolicy.WritePrivate(path, []byte(value)); err != nil {
		log.Printf("publish node readiness: %v", err)
	}
}

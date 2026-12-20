// Package agent coordinates policy restoration, reconciliation and acknowledgements.
package agent

import (
	"context"
	"log"
	"net/http"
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
		candidate, err := source.Fetch(ctx, client, applied)
		if err == nil {
			err = runtime.Apply(ctx, candidate, applied)
		}
		if err != nil {
			log.Printf("sync policy for %s: %v", source.Node, err)
			timer.Reset(interval)
			continue
		}
		if candidate.Snapshot.Version > applied {
			applied = candidate.Snapshot.Version
			timer.Reset(0)
			continue
		}
		timer.Reset(interval)
	}
}

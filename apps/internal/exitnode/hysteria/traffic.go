package hysteria

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/telemetry"
)

// Counters are read without resetting the engine. A user removed and added
// again may have a new raw counter inside the same engine process.
type counters struct {
	report telemetry.Report
	last   map[string]uint64
}

func newCounters() counters {
	return counters{report: telemetry.Report{Epoch: rand.Text(), Bytes: make(map[string]uint64)}, last: make(map[string]uint64)}
}

func (c *counters) observe(raw map[string]uint64) {
	for id, total := range raw {
		login, _, _ := strings.Cut(id, "-")
		if len(login) != 17 || login[0] != 'u' {
			continue
		}
		old := c.last[id]
		delta := total
		if total >= old {
			delta -= old
		}
		c.last[id] = total
		c.report.Bytes[login] += delta
	}
}

// Collect samples each live engine once, at the exit where it authenticates
// the account. Relay throughput does not contribute to account totals.
func (r *Routes) Collect(ctx context.Context, ledger *telemetry.Ledger) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var failures []error
	hysteriaEpochs := make(map[string]bool)
	for _, engine := range r.active {
		if engine.hysteriaProcess.alive() {
			hysteriaEpochs[engine.hysteriaCounters.report.Epoch] = true
			sample, cancel := context.WithTimeout(ctx, 2*time.Second)
			hysteria, err := engine.hysteria.readTraffic(sample)
			cancel()
			if err == nil {
				engine.hysteriaCounters.observe(hysteria)
				err = ledger.Observe("hysteria", engine.hysteriaCounters.report)
			}
			failures = append(failures, err)
		}
	}
	failures = append(failures, ledger.Compact("hysteria", hysteriaEpochs))
	return errors.Join(failures...)
}

func (h *authenticator) readTraffic(ctx context.Context) (map[string]uint64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ControlURL+"/traffic", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", h.Secret)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	var report map[string]struct {
		TX uint64 `json:"tx"`
		RX uint64 `json:"rx"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&report) != nil {
		return nil, errors.New("could not read Hysteria traffic counters")
	}
	result := make(map[string]uint64, 2*len(report))
	for id, bytes := range report {
		result[id+"-tx"], result[id+"-rx"] = bytes.TX, bytes.RX
	}
	return result, nil
}

package exitnode

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/telemetry"
)

func (m *Managed) collectTraffic(ctx context.Context) {
	if m.traffic == nil {
		var err error
		m.traffic, err = telemetry.Open(filepath.Join(m.registration.StateDir, "traffic.json"))
		if err != nil {
			log.Printf("open traffic ledger: %v", err)
			return
		}
		m.done.Add(1)
		go m.reportTraffic(ctx, m.traffic)
	}
	if err := m.engines.Collect(ctx, m.traffic); err != nil {
		log.Printf("sample engine traffic: %v", err)
	}
	files, _ := filepath.Glob(filepath.Join(m.registration.StateDir, "exit", "traffic", "*.json"))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var report telemetry.Report
		if err = json.Unmarshal(raw, &report); err == nil {
			err = m.traffic.Observe("caddy", report)
		}
		if err != nil {
			log.Printf("sample Naive traffic: %v", err)
		}
	}
}

func (m *Managed) reportTraffic(ctx context.Context, ledger *telemetry.Ledger) {
	defer m.done.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		m.publishTraffic(ctx, ledger)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Managed) publishTraffic(ctx context.Context, ledger *telemetry.Ledger) {
	report, updated := ledger.Snapshot()
	if updated.IsZero() {
		return
	}
	token, err := os.ReadFile(filepath.Join(m.registration.StateDir, "node-token"))
	if err != nil {
		return
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, m.registration.PolicyURL+"/traffic", bytes.NewReader(raw))
	if err != nil {
		return
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		log.Printf("publish traffic: controller returned HTTP %d", response.StatusCode)
	}
}

package panel

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/stackstate"
	"github.com/keshon/orem/apps/internal/telemetry"
)

func (p *policyService) receiveTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := r.Header.Values("Authorization")
	if !exitID.MatchString(id) || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	p.mu.Lock()
	record, err := fleet.Load(p.dir, id)
	p.mu.Unlock()
	presented := hashExitToken(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil || record.Node == nil || !record.IsExit() || subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(presented)) != 1 {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	var report telemetry.Report
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&report)
	if err != nil || decoder.Decode(new(any)) != io.EOF || report.Validate() != nil {
		http.Error(w, "Invalid traffic report.", http.StatusBadRequest)
		return
	}
	accounts, err := stackstate.LoadAccounts(p.registry)
	if err != nil || p.traffic == nil {
		http.Error(w, "Traffic ledger unavailable.", http.StatusServiceUnavailable)
		return
	}
	// Probe identities and deleted accounts are absent from the user registry.
	allowed := make(map[string]uint64, len(accounts))
	for _, account := range accounts {
		if total, ok := report.Bytes[account.Login]; ok {
			allowed[account.Login] = total
		}
	}
	report.Bytes = allowed
	if err = p.traffic.Observe(id, report); err != nil {
		http.Error(w, "Could not persist traffic report.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

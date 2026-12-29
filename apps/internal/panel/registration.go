package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
)

func (p *policyService) register(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !exitID.MatchString(id) || id == "local" {
		http.Error(w, "Invalid exit ID.", http.StatusBadRequest)
		return
	}
	var request struct {
		Users []string `json:"users"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	err := decoder.Decode(&request)
	if err != nil || decoder.Decode(new(any)) != io.EOF || len(request.Users) == 0 {
		http.Error(w, "Select users for this exit.", http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	path := fleet.RecordPath(p.dir, id)
	_, err = os.Stat(path)
	if !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "Exit already registered or registry unavailable.", http.StatusConflict)
		return
	}
	rows, err := os.ReadFile(p.registry)
	if err != nil {
		http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	logins := usernamesForExit(string(rows), request.Users)
	if len(logins) != len(request.Users) {
		http.Error(w, "Unknown or duplicate user.", http.StatusBadRequest)
		return
	}
	p.issueRegistration(w, id, fleet.Record{Logins: logins})
}

// issueRegistration runs under the registry lock and publishes a new identity once.
func (p *policyService) issueRegistration(w http.ResponseWriter, id string, record fleet.Record) {
	reg, err := p.newRegistration(id, record)
	if err != nil {
		http.Error(w, "Could not register the node.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, reg)
}

func (p *policyService) newRegistration(id string, record fleet.Record) (registration.Config, error) {
	random := make([]byte, 32)
	_, err := rand.Read(random)
	if err != nil {
		return registration.Config{}, err
	}
	token := hex.EncodeToString(random)
	if record.Node != nil {
		record.Node.InvitationHash = hashExitToken(token)
		record.Node.InvitationExpires = time.Now().Add(30 * time.Minute)
		record.TokenHash = ""
	} else {
		record.TokenHash = hashExitToken(token)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return registration.Config{}, err
	}
	err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), data)
	if err != nil {
		return registration.Config{}, err
	}
	public := p.key.Public().(ed25519.PublicKey)
	policyURL := ""
	if p.publicHost != "" {
		policyURL = "https://" + p.publicHost + "/exit-policy/" + id
	}
	return registration.Config{ID: id, Token: token, PublicKey: hex.EncodeToString(public), PolicyURL: policyURL}, nil
}

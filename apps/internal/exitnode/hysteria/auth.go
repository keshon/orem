package hysteria

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
)

// authenticator is the HTTP auth endpoint for an official Hysteria server.
type authenticator struct {
	ControlURL string
	Secret     string
	users      atomic.Pointer[map[[sha256.Size]byte]string]
}

func (h *authenticator) Apply(ctx context.Context, users map[string]string) error {
	byPassword := make(map[[sha256.Size]byte]string, len(users))
	for login, password := range users {
		digest := sha256.Sum256([]byte(password))
		if h.ControlURL != "" {
			// A password replacement gives new sessions a different ID.
			login += "-" + hex.EncodeToString(digest[:8])
		}
		byPassword[digest] = login
	}
	h.users.Store(&byPassword)
	if h.ControlURL == "" {
		return nil
	}
	allowed := make(map[string]bool, len(byPassword))
	for _, id := range byPassword {
		allowed[id] = true
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.ControlURL+"/online", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", h.Secret)
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var online map[string]int
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&online) != nil {
		return errors.New("could not read online Hysteria clients")
	}
	var removed []string
	for id := range online {
		if !allowed[id] {
			removed = append(removed, id)
		}
	}
	if len(removed) == 0 {
		return nil
	}
	body, err := json.Marshal(removed)
	if err != nil {
		return err
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, h.ControlURL+"/kick", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", h.Secret)
	kicked, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer kicked.Body.Close()
	if kicked.StatusCode != http.StatusOK {
		return errors.New("could not disconnect revoked Hysteria clients")
	}
	return nil
}

func (h *authenticator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/auth" {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Auth string `json:"auth"`
	}
	body := http.MaxBytesReader(w, r.Body, 4096)
	err := json.NewDecoder(body).Decode(&request)
	if err != nil {
		http.Error(w, "invalid auth request", http.StatusBadRequest)
		return
	}

	var login string
	users := h.users.Load()
	if users != nil && request.Auth != "" {
		digest := sha256.Sum256([]byte(request.Auth))
		login = (*users)[digest]
	}
	response := struct {
		OK bool   `json:"ok"`
		ID string `json:"id"`
	}{OK: login != "", ID: login}
	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		// A disconnected caller has already lost this authentication request.
		return
	}
}

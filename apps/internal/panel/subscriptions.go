package panel

import (
	"encoding/base64"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

var subscriptionToken = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (p *panel) subscription(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	action := r.PathValue("action")
	if !username.MatchString(name) {
		http.Error(w, "Invalid username.", http.StatusBadRequest)
		return
	}

	var command string
	switch action {
	case "view":
		stack, err := stackstate.Read(p.root)
		if err != nil {
			writeError(w, err)
			return
		}
		account, err := stackstate.FindAccount(stack.Accounts, name)
		if err != nil || !account.Enabled() {
			http.Error(w, "Subscription unavailable.", http.StatusNotFound)
			return
		}
		link := ""
		if account.Token != "" {
			link = "https://" + stack.Catalog.Host + "/subscriptions/" + account.Token
		}
		writeJSON(w, http.StatusOK, map[string]string{"link": link})
		return
	case "copy":
		command = "subscription"
	case "rotate":
		command = "subscription-rotate"
	case "revoke":
		command = "subscription-revoke"
	default:
		http.NotFound(w, r)
		return
	}

	output, err := p.command(command, name)
	if err != nil {
		writeError(w, err)
		return
	}
	if action == "revoke" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Link string `json:"link"`
	}{Link: strings.TrimSpace(output)})
}

func (p *panel) subscriptionFeed(w http.ResponseWriter, r *http.Request, slots chan struct{}) {
	token := r.PathValue("token")
	if !subscriptionToken.MatchString(token) {
		http.NotFound(w, r)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Subscription service busy.", http.StatusServiceUnavailable)
		return
	}

	stack, err := stackstate.Read(p.root)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	links, err := profiles.Feed(stack.Catalog, stack.Accounts, token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	payload := base64.StdEncoding.EncodeToString([]byte(profiles.Links(links)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Profile-Title", "OREM")
	w.Header().Set("Content-Disposition", `attachment; filename="OREM"`)
	io.WriteString(w, payload)
}

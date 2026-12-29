package panel

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/keshon/orem/apps/internal/nodepolicy"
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
	for _, account := range stack.Accounts {
		if account.Token != token {
			continue
		}
		disabled, err := p.subscriptionPreferences(account.Login)
		if err != nil {
			writeError(w, err)
			return
		}
		links = slices.DeleteFunc(links, func(profile profiles.Profile) bool { return slices.Contains(disabled, string(profile.Protocol)) })
		break
	}
	appearance, err := profiles.ReadAppearance(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	appearance.Apply(stack.Catalog, links)
	appearance = appearance.Effective()
	payload := base64.StdEncoding.EncodeToString([]byte(profiles.Links(links)))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	title := appearance.Title
	if title != profiles.DefaultTitle {
		title = "base64:" + base64.StdEncoding.EncodeToString([]byte(title))
	}
	w.Header().Set("Profile-Title", title)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": appearance.Title}))
	io.WriteString(w, payload)
}

var subscriptionPreferencesMu sync.Mutex

func (p *panel) subscriptionPreferencesPath(login string) string {
	return filepath.Join(p.root, ".state", "subscription-protocols", fmt.Sprintf("%x.json", sha256.Sum256([]byte(login))))
}
func (p *panel) subscriptionPreferences(login string) ([]string, error) {
	raw, err := os.ReadFile(p.subscriptionPreferencesPath(login))
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	var disabled []string
	err = json.Unmarshal(raw, &disabled)
	return disabled, err
}
func (p *panel) subscriptionProtocol(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Protocol string
		Enabled  bool
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil || !slices.Contains([]string{"naive+https", "hysteria2"}, input.Protocol) {
		http.Error(w, "Invalid subscription protocol.", 400)
		return
	}
	subscriptionPreferencesMu.Lock()
	defer subscriptionPreferencesMu.Unlock()
	stack, err := stackstate.Read(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	account, err := stackstate.FindAccount(stack.Accounts, r.PathValue("name"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	disabled, err := p.subscriptionPreferences(account.Login)
	if err != nil {
		writeError(w, err)
		return
	}
	visible := hasSubscriptionProfile(stack.Catalog, account, disabled)
	disabled = slices.DeleteFunc(disabled, func(protocol string) bool { return protocol == input.Protocol })
	if !input.Enabled {
		disabled = append(disabled, input.Protocol)
		if visible && !hasSubscriptionProfile(stack.Catalog, account, disabled) {
			http.Error(w, "Keep at least one available protocol in this subscription.", http.StatusConflict)
			return
		}
	}
	raw, _ := json.Marshal(disabled)
	path := p.subscriptionPreferencesPath(account.Login)
	if err = os.MkdirAll(filepath.Dir(path), 0700); err == nil {
		err = nodepolicy.WritePrivate(path, raw)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, disabled)
}

func hasSubscriptionProfile(c stackstate.Catalog, account stackstate.Account, hidden []string) bool {
	if !account.Enabled() || account.Token == "" {
		return false
	}
	naive := !slices.Contains(hidden, string(stackstate.Naive))
	hysteria := c.Disabled.Enabled(stackstate.Hysteria2) && !slices.Contains(hidden, string(stackstate.Hysteria2))
	return slices.ContainsFunc(c.Routes(), func(route stackstate.Route) bool {
		return account.Allows(route) && (naive || hysteria && route.Protocols != nil)
	})
}

// Only report subscriptions that would lose their last visible profile.
func (p *panel) emptySubscriptions(stack stackstate.Stack, next stackstate.DisabledProtocols) ([]string, error) {
	var affected []string
	updated := stack.Catalog
	updated.Disabled = next
	for _, account := range stack.Accounts {
		if !account.Enabled() || account.Token == "" {
			continue
		}
		hidden, err := p.subscriptionPreferences(account.Login)
		if err != nil {
			return nil, err
		}
		if hasSubscriptionProfile(stack.Catalog, account, hidden) && !hasSubscriptionProfile(updated, account, hidden) {
			affected = append(affected, account.Name)
		}
	}
	return affected, nil
}

package panel

import (
	"crypto/rand"
	"net/http"
	"sync"
	"time"
)

const sessionCookie = "naive_panel_session"
const sessionLifetime = 8 * time.Hour

type httpsPanel struct{}

type sessions struct {
	mu      sync.Mutex
	expires map[string]time.Time
}

func (s *sessions) valid(r *http.Request) bool {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expires[cookie.Value].After(time.Now())
}

func (p *panel) sessionStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"signedIn": p.sessions.valid(r)})
}

func (p *panel) signIn(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	token := rand.Text()
	old, _ := r.Cookie(sessionCookie)

	p.sessions.mu.Lock()
	if p.sessions.expires == nil {
		p.sessions.expires = make(map[string]time.Time)
	}
	for value, expiry := range p.sessions.expires {
		if !expiry.After(now) {
			delete(p.sessions.expires, value)
		}
	}
	if old != nil {
		delete(p.sessions.expires, old.Value)
	}
	p.sessions.expires[token] = now.Add(sessionLifetime)
	p.sessions.mu.Unlock()

	setSessionCookie(w, r, token, int(sessionLifetime/time.Second))
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) signOut(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err == nil {
		p.sessions.mu.Lock()
		delete(p.sessions.expires, cookie.Value)
		p.sessions.mu.Unlock()
	}
	setSessionCookie(w, r, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	// The browser scopes the cookie to the URL directory, including any proxy prefix.
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, MaxAge: maxAge,
		Secure:   r.Context().Value(httpsPanel{}) == true,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

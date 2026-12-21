package gateway

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"net/http"
	"slices"
	"sync"
	"time"
)

func ServeIssuer(listen string, signer Signer, store enrollment.Store, lifetime time.Duration, rotation string, exitPolicy nodepolicy.InstalledPolicy) error {
	if listen == "" || store == "" || lifetime < time.Minute || lifetime > 90*24*time.Hour {
		return errors.New("issuer requires a private listener, enrollment state and certificate lifetime from one minute to 90 days")
	}
	_, err := signer.Load(time.Now())
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	var peerWrites sync.Mutex
	mux.HandleFunc("POST /enroll", issuerHandler(signer, store, lifetime, false, rotation, exitPolicy, &peerWrites))
	mux.HandleFunc("POST /renew", issuerHandler(signer, store, lifetime, true, rotation, nodepolicy.InstalledPolicy{}, nil))
	if exitPolicy.Dir != "" {
		mux.HandleFunc("POST /invite/{route}", relayControl(exitPolicy, store, "invite", &peerWrites))
		mux.HandleFunc("POST /replace/{route}", relayControl(exitPolicy, store, "replace", &peerWrites))
		mux.HandleFunc("POST /retire/{route}", relayControl(exitPolicy, store, "retire", &peerWrites))
		mux.HandleFunc("GET /peer/{route}", relayControl(exitPolicy, store, "peer", &peerWrites))
	}
	server := http.Server{
		Addr: listen, Handler: mux, ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, MaxHeaderBytes: 8192,
	}
	return server.ListenAndServe()
}

func relayControl(policy nodepolicy.InstalledPolicy, store enrollment.Store, action string, peerWrites *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snapshot, err := policy.Read()
		values := r.Header.Values("Authorization")
		if err != nil || len(snapshot.RelayControl) != 64 || len(values) != 1 ||
			subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+snapshot.RelayControl)) != 1 {
			http.Error(w, "Forbidden.", http.StatusForbidden)
			return
		}
		route := r.PathValue("route")
		if !enrollment.ValidRoute(route) {
			http.Error(w, "Invalid route ID.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if action == "retire" {
			if slices.Contains(snapshot.RelayRoutes, route) {
				http.Error(w, "The relay route is active on this exit.", http.StatusConflict)
				return
			}
			peerWrites.Lock()
			err := store.Retire(route)
			peerWrites.Unlock()
			if err != nil {
				http.Error(w, "Could not retire the relay identity.", http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte("{}"))
			return
		}
		if action == "invite" || action == "replace" {
			now := time.Now()
			var token string
			if action == "replace" {
				if slices.Contains(snapshot.RelayRoutes, route) {
					http.Error(w, "The relay route is active on this exit.", http.StatusConflict)
					return
				}
				peerWrites.Lock()
				token, err = store.InviteReplacement(route, now)
				peerWrites.Unlock()
			} else {
				token, err = store.Invite(route, now)
			}
			if err != nil {
				http.Error(w, "Route already enrolled or invitation unavailable.", http.StatusConflict)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"token": token})
			return
		}
		peerWrites.Lock()
		defer peerWrites.Unlock()
		peer, err := store.Lookup(enrollment.Address(route))
		if err != nil || peer.Route != route {
			http.NotFound(w, r)
			return
		}
		if peer.ReplacementPending(time.Now()) {
			http.Error(w, "A replacement key is waiting to enroll.", http.StatusConflict)
			return
		}
		json.NewEncoder(w).Encode(peer)
	}
}

func issuerHandler(signer Signer, store enrollment.Store, lifetime time.Duration, renew bool, rotation string, exitPolicy nodepolicy.InstalledPolicy, peerWrites *sync.Mutex) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pair, err := signer.Load(time.Now())
		if err != nil {
			http.Error(w, "Relay signer unavailable.", http.StatusServiceUnavailable)
			return
		}
		issuer := enrollment.Issuer{Store: store, CA: pair, Lifetime: lifetime, PeerWrites: peerWrites}
		if renew {
			if rotation != "" {
				issuer.Rotation = &enrollment.RotationExchange{Directory: rotation}
			}
			issuer.Renew(w, r)
			return
		}
		if exitPolicy.Dir != "" {
			issuer.AllowReplacement = func(route string) bool {
				snapshot, err := exitPolicy.Read()
				return err == nil && len(snapshot.RelayControl) == 64 && !slices.Contains(snapshot.RelayRoutes, route)
			}
		}
		issuer.ServeHTTP(w, r)
	}
}

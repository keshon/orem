package exitnode

import (
	"crypto/subtle"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func servePolicy(listen, cert, key, path, token string) error {
	if cert == "" || key == "" || path == "" || len(token) < 32 {
		return errors.New("serve requires TLS files, a snapshot file and a dedicated bearer token")
	}
	mux := http.NewServeMux()
	mux.Handle("GET /policy", policyHandler(path, token))
	server := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second}
	return server.ListenAndServeTLS(cert, key)
}

func policyHandler(path, token string) http.HandlerFunc {
	var lastApplied atomic.Uint64
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		values := r.Header.Values("Authorization")
		if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+token)) != 1 {
			http.Error(w, "Forbidden.", http.StatusForbidden)
			return
		}
		if version, err := strconv.ParseUint(r.Header.Get("X-Applied-Policy"), 10, 64); err == nil &&
			version != lastApplied.Swap(version) {
			log.Printf("exit acknowledged policy version %d", version)
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) > nodepolicy.MaxSnapshot {
			http.Error(w, "Policy unavailable.", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}
}

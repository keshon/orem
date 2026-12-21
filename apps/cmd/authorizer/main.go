package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

var registryCredentials = regexp.MustCompile(`^u[0-9a-f]{16}:[0-9a-f]{64}$`)

var registryRoutes = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}(,[a-z][a-z0-9-]{0,31})*$`)

func main() {
	listen := flag.String("listen", "127.0.0.1:8081", "private HTTP listener")
	registry := flag.String("registry", ".state/users", "path to the ctl user registry")
	peers := flag.String("enrollment-state", "", "optional enrolled relay state directory")
	exitPolicy := flag.String("exit-policy-state", "", "managed exit agent state directory")
	policyNode := flag.String("exit-policy-node", "", "expected policy node ID")
	policyKey := flag.String("exit-policy-key", "", "pinned hex Ed25519 public key")
	policyKeyFile := flag.String("exit-policy-key-file", "", "file containing the pinned hex Ed25519 public key")
	policyUnified := flag.Bool("exit-policy-unified", false, "read the committed unified node policy")
	flag.Parse()

	policy, err := nodepolicy.LoadInstalledPolicy(*exitPolicy, *policyNode, *policyKey, *policyKeyFile, *policyUnified)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	a := authorizer{registry: *registry, peers: enrollment.Store(*peers), exitPolicy: policy}
	mux.Handle("GET /authorize", a)
	mux.HandleFunc("GET /healthz", a.health)
	mux.HandleFunc("GET /relay-ready", a.relayReady)
	server := http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}

	err = server.ListenAndServe()
	if err != nil {
		log.Fatal(err)
	}
}

type authorizer struct {
	registry   string
	peers      enrollment.Store
	exitPolicy nodepolicy.InstalledPolicy
}

func (a authorizer) enrolledPeer(ingress string) (enrollment.Peer, bool) {
	value, enrolled := strings.CutPrefix(ingress, "enrolled:")
	if !enrolled || a.peers == "" {
		return enrollment.Peer{}, false
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return enrollment.Peer{}, false
	}
	peer, err := a.peers.Lookup(address)
	return peer, err == nil
}

func (a authorizer) relayReady(w http.ResponseWriter, r *http.Request) {
	peer, ok := a.enrolledPeer(r.Header.Get("X-Naive-Ingress"))
	key := r.Header.Get("X-Naive-Probe-Key")
	if !ok || subtle.ConstantTimeCompare([]byte(key), []byte(peer.Key)) != 1 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("X-Naive-Route", peer.Route)
	if a.exitPolicy.Dir != "" {
		snapshot, err := a.exitPolicy.Read()
		if err == nil && slices.Contains(snapshot.RelayRoutes, peer.Route) {
			w.Header().Set("X-Naive-Policy-Ready", "true")
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a authorizer) publishedRoute(route string) bool {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(a.registry), "routes.conf"))
	if err != nil {
		return false
	}
	for fields := range stackstate.RouteRows(string(data)) {
		if len(fields) > 1 && fields[0] == route {
			return true
		}
	}
	return false
}

func (a authorizer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Basic") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	credentials, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	ingress := r.Header.Values("X-Naive-Ingress")
	route := ""
	if len(ingress) == 1 {
		route = ingress[0]
	}
	enrolled := strings.HasPrefix(route, "enrolled:")
	if enrolled {
		peer, ok := a.enrolledPeer(route)
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		route = peer.Route
		if a.exitPolicy.Dir == "" && !a.publishedRoute(route) {
			if a.authorizeRouteProbe(route, credentials) {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	allowed, err := a.authorize(credentials, route, enrolled)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !allowed && a.exitPolicy.Dir == "" {
		allowed = a.authorizeRouteProbe(route, credentials)
	}
	if !allowed {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	login, _, _ := strings.Cut(string(credentials), ":")
	w.Header().Set("X-Orem-Login", login)
	w.WriteHeader(http.StatusNoContent)
}

func (a authorizer) authorizeRouteProbe(route string, credentials []byte) bool {
	if route != "direct" && !enrollment.ValidRoute(route) {
		return false
	}
	file, err := os.Open(filepath.Join(filepath.Dir(a.registry), "relay-probes", route))
	if err != nil {
		return false
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	age := time.Since(info.ModTime())
	if age < 0 || age > time.Minute {
		return false
	}
	allowed, err := authorizeRegistry(file, credentials, route)
	return err == nil && allowed
}

func (a authorizer) health(w http.ResponseWriter, _ *http.Request) {
	_, err := a.authorize(nil, "", false)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a authorizer) authorize(credentials []byte, route string, enrolled bool) (bool, error) {
	if a.exitPolicy.Dir != "" {
		snapshot, err := a.exitPolicy.Read()
		if err != nil {
			return false, err
		}
		if enrolled && !slices.Contains(snapshot.RelayRoutes, route) {
			return false, nil
		}
		return authorizeRegistry(strings.NewReader(snapshot.Registry), credentials, route)
	}

	// ctl publishes a complete registry by rename. Each CONNECT opens the current file.
	file, err := os.Open(a.registry)
	if err != nil {
		return false, err
	}
	defer file.Close()
	return authorizeRegistry(file, credentials, route)
}

func authorizeRegistry(registry io.Reader, credentials []byte, route string) (bool, error) {
	scanner := bufio.NewScanner(registry)
	matched := 0
	active := false
	for scanner.Scan() {
		account := stackstate.ParseAccount(scanner.Text())
		switch {
		case account.FieldCount == 3:
		case (account.FieldCount >= 5 && account.FieldCount <= 7) && account.Status == "enabled":
		case (account.FieldCount >= 5 && account.FieldCount <= 7) && account.Status == "disabled":
			continue
		default:
			return false, errors.New("invalid registry row")
		}

		saved := account.Login + ":" + account.Password
		if !registryCredentials.MatchString(saved) {
			return false, errors.New("invalid registry credentials")
		}
		active = true
		routeAllowed := true
		if account.FieldCount == 7 {
			if !registryRoutes.MatchString(account.Routes) {
				return false, errors.New("invalid registry route policy")
			}
			routeAllowed = account.Allows(stackstate.Route{ID: route})
		}
		if routeAllowed {
			matched |= subtle.ConstantTimeCompare(credentials, []byte(saved))
		}
	}

	err := scanner.Err()
	if err != nil {
		return false, err
	}
	if !active {
		return false, errors.New("no enabled accounts")
	}
	return matched == 1, nil
}

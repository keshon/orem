package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

//go:embed index.html orem.svg not-found.html panel.css interaction.css panel.js relay-command.js topology.css topology-camera.js topology.js
var assets embed.FS

const commandTimeout = 30 * time.Second
const commandGrace = 5 * time.Second

var username = regexp.MustCompile("^[a-z][a-z0-9_-]{0,31}$")

type panel struct {
	root           string
	shell          string
	mu             sync.Mutex
	sessions       sessions
	changes        changes
	enrollment     *relayEnrollment
	exits          *exitPolicies
	healthMu       sync.Mutex
	healthRevision string
	health         map[string]routeHealth
}

func main() {
	root := flag.String("stack", ".", "directory containing ctl")
	shell := flag.String("shell", "sh", "shell executable")
	port := flag.Uint("port", 8090, "HTTP port (0 picks a free port)")
	bind := flag.String("bind", "127.0.0.1", "IPv4 bind address")
	publicHost := flag.String("public-host", "", "optional public hostname used by the HTTPS reverse proxy")
	enrollmentURL := flag.String("relay-enrollment-url", "", "public HTTPS relay enrollment endpoint")
	gateway := flag.String("relay-gateway", "", "shared relay gateway host and port")
	gatewayName := flag.String("relay-gateway-name", "", "gateway certificate DNS name")
	relayImage := flag.String("relay-image", "", "registry image for enrolled relays")
	relayArchive := flag.String("relay-image-archive", "", "optional HTTPS Docker image archive")
	relayArchiveHash := flag.String("relay-image-sha256", "", "optional SHA-256 of the Docker image archive")
	exitSigner := flag.String("exit-policy-key", os.Getenv("EXIT_POLICY_KEY"), "optional hex Ed25519 signing key for exit policies")
	probeCA := flag.String("relay-probe-ca", "", "optional CA for checking public relay TLS")
	flag.Parse()

	rootPath, err := filepath.Abs(*root)
	if err != nil {
		log.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(rootPath, "ctl"))
	if err != nil {
		log.Fatal(err)
	}
	shellPath, err := exec.LookPath(*shell)
	if err != nil {
		log.Fatal(err)
	}

	listener, err := net.Listen("tcp4", net.JoinHostPort(*bind, fmt.Sprint(*port)))
	if err != nil {
		log.Fatal(err)
	}
	address := listener.Addr().String()
	enrollment, err := configureEnrollment(*enrollmentURL, *gateway, *gatewayName, *relayImage, *relayArchive, *relayArchiveHash,
		filepath.Join(rootPath, ".state", "relay-enrollment"))
	if err != nil {
		log.Fatal(err)
	}
	if enrollment != nil {
		enrollment.probeCA = *probeCA
	}
	exits, err := configureExitPolicies(rootPath, *exitSigner, *publicHost)
	if err != nil {
		log.Fatal(err)
	}
	app := &panel{root: rootPath, shell: shellPath, enrollment: enrollment, exits: exits}
	server := &http.Server{
		Handler:           app.handler(net.JoinHostPort("127.0.0.1", fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)), *publicHost),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Printf("Users panel at http://%s", address)
	ctx, cancel := context.WithCancel(context.Background())
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		app.runHealth(ctx)
	}()
	err = server.Serve(listener)
	cancel()
	<-healthDone
	log.Fatal(err)
}

func (p *panel) handler(host, publicHost string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", serveAsset("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /orem.svg", serveAsset("orem.svg", "image/svg+xml"))
	mux.HandleFunc("GET /panel.css", serveAsset("panel.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /interaction.css", serveAsset("interaction.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /panel.js", serveAsset("panel.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /relay-command.js", serveAsset("relay-command.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /topology.css", serveAsset("topology.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /topology-camera.js", serveAsset("topology-camera.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /topology.js", serveAsset("topology.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /session", p.sessionStatus)
	mux.HandleFunc("POST /session", p.signIn)
	mux.HandleFunc("POST /logout", p.signOut)
	mux.HandleFunc("GET /details", p.details)
	mux.HandleFunc("GET /setup", p.setup)
	mux.HandleFunc("GET /setup/health", p.healthStatus)
	mux.HandleFunc("POST /setup/routes", p.saveRoute)
	mux.HandleFunc("POST /setup/user-routes/{name}", p.availableUserRoutes)
	probeSlot := make(chan struct{}, 1)
	mux.HandleFunc("POST /setup/routes/{id}/latency", func(w http.ResponseWriter, r *http.Request) {
		select {
		case probeSlot <- struct{}{}:
			defer func() { <-probeSlot }()
			p.routeLatency(w, r)
		default:
			http.Error(w, "A route test is already running.", http.StatusTooManyRequests)
		}
	})
	mux.HandleFunc("POST /setup/reconnect/{action}", p.reconnectRelay)
	mux.HandleFunc("POST /setup/node-label", p.renameNode)
	mux.HandleFunc("POST /setup/relay-invitations/{id}", p.inviteRelay)
	mux.HandleFunc("GET /operations/{id}", p.operation)
	if p.exits != nil {
		mux.HandleFunc("GET /setup/exits", p.exits.list)
		mux.HandleFunc("POST /setup/exits/{id}", p.exits.register)
		mux.HandleFunc("POST /setup/nodes/{id}", p.registerNode)
		mux.HandleFunc("GET /setup/exits/{id}", p.exits.status)
		mux.HandleFunc("GET /exit-policy/{id}", p.exits.serve)
		mux.HandleFunc("POST /exit-policy/{id}/enroll", p.exits.enrollNode)
		mux.HandleFunc("POST /exit-policy/{id}/traffic", p.exits.receiveTraffic)
		mux.HandleFunc("POST /setup/relays/{id}", p.registerRelay)
		mux.HandleFunc("POST /setup/relays/{id}/upstream", p.exits.setRelayUpstream)
		mux.HandleFunc("POST /setup/relays/{id}/listener/{action}", p.manageListener)
	}
	mux.HandleFunc("GET /users", p.users)
	mux.HandleFunc("POST /users", p.add)
	mux.HandleFunc("POST /users/{name}/revoke", p.revoke)
	mux.HandleFunc("POST /users/{name}/rename", p.rename)
	mux.HandleFunc("POST /users/{name}/password-rotate", func(w http.ResponseWriter, r *http.Request) {
		p.change(w, r, "password-rotate", r.PathValue("name"))
	})
	mux.HandleFunc("POST /users/{name}/access/{action}", p.access)
	mux.HandleFunc("POST /users/{name}/routes", p.setUserRoutes)
	mux.HandleFunc("POST /users/{name}/link/{route}", p.link)
	mux.HandleFunc("POST /users/{name}/transport-profiles", p.transportProfiles)
	mux.HandleFunc("POST /users/{name}/subscription/{action}", p.subscription)
	feedSlots := make(chan struct{}, 4)
	mux.HandleFunc("GET /subscriptions/{token}", func(w http.ResponseWriter, r *http.Request) {
		p.subscriptionFeed(w, r, feedSlots)
	})

	checked := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'")
		if r.Host != host && (publicHost == "" || r.Host != publicHost) {
			http.Error(w, "Use the panel's loopback address.", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "Expected JSON.", http.StatusUnsupportedMediaType)
			return
		}
		if r.Host == publicHost {
			r = r.WithContext(context.WithValue(r.Context(), httpsPanel{}, true))
		}
		requiresSession := r.URL.Path == "/setup" || strings.HasPrefix(r.URL.Path, "/setup/") || r.URL.Path == "/details" || r.URL.Path == "/users" || strings.HasPrefix(r.URL.Path, "/users/") || strings.HasPrefix(r.URL.Path, "/operations/")
		if requiresSession && !p.sessions.valid(r) {
			http.Error(w, "Sign in to manage users.", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") {
			_, pattern := mux.Handler(r)
			if pattern == "" {
				serveNotFound(w, r)
				return
			}
		}
		checked.ServeHTTP(w, r)
	})
}

func serveNotFound(w http.ResponseWriter, r *http.Request) {
	page, err := assets.ReadFile("not-found.html")
	if err != nil {
		http.Error(w, "Page not found.", http.StatusNotFound)
		return
	}

	// Relative links keep the page inside the mount point used by the reverse proxy.
	depth := strings.Count(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	root := strings.Repeat("../", depth) + "./"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, strings.ReplaceAll(string(page), "__PANEL_ROOT__", root))
}

func serveAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, err := assets.ReadFile(name)
		if err != nil {
			http.Error(w, "Page unavailable.", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Write(data)
	}
}

func (p *panel) availableUserRoutes(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !username.MatchString(name) {
		http.Error(w, "Invalid user.", http.StatusBadRequest)
		return
	}
	links, err := p.userProfiles(name, "")
	if err != nil {
		writeError(w, err)
		return
	}
	routes := make([]string, 0, len(links))
	for _, link := range links {
		if link.Protocol == stackstate.Naive {
			routes = append(routes, link.Route)
		}
	}
	writeJSON(w, http.StatusOK, routes)
}

func (p *panel) details(w http.ResponseWriter, _ *http.Request) {
	type user struct {
		Name         string   `json:"name"`
		Enabled      bool     `json:"enabled"`
		Created      string   `json:"created,omitempty"`
		Routes       []string `json:"routes,omitempty"`
		TrafficBytes *uint64  `json:"trafficBytes,omitempty"`
	}
	stack, err := stackstate.Read(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	traffic := map[string]uint64(nil)
	if p.exits != nil && p.exits.traffic != nil {
		report, updated := p.exits.traffic.Snapshot()
		if !updated.IsZero() {
			traffic = report.Bytes
		}
	}
	users := make([]user, 0, len(stack.Accounts))
	for _, a := range stack.Accounts {
		record := user{Name: a.Name, Enabled: a.Enabled(), Created: a.Created}
		if total, ok := traffic[a.Login]; ok {
			record.TrafficBytes = &total
		}
		if a.Routes != "" {
			record.Routes = strings.Split(a.Routes, ",")
		}
		users = append(users, record)
	}
	_, relay := stack.Catalog.Route("relay")
	writeJSON(w, http.StatusOK, struct {
		Users       []user `json:"users"`
		Relay       bool   `json:"relay"`
		RouteAccess bool   `json:"routeAccess"`
	}{Users: users, Relay: relay, RouteAccess: stack.Catalog.RouteAccess})
}

func (p *panel) setup(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), commandTimeout)
	defer cancel()

	topology, err := p.readTopology(ctx)
	if err != nil {
		http.Error(w, "Unable to read stack configuration.", http.StatusServiceUnavailable)
		return
	}
	var statuses []exitStatus
	if p.exits != nil {
		statuses, err = p.exits.statuses()
		topology.NodeRegistration = true
		topology.NodeStatusUnavailable = err != nil
	}
	topology.Nodes = topology.nodes(statuses)
	p.healthMu.Lock()
	if p.healthRevision == topology.Revision {
		topology.Health = maps.Clone(p.health)
	}
	p.healthMu.Unlock()
	writeJSON(w, http.StatusOK, topology)
}

func (p *panel) users(w http.ResponseWriter, _ *http.Request) {
	accounts, err := stackstate.LoadAccounts(filepath.Join(p.root, ".state", "users"))
	if err != nil {
		writeError(w, err)
		return
	}
	names := make([]string, 0, len(accounts))
	for _, a := range accounts {
		names = append(names, a.Name)
	}
	writeJSON(w, http.StatusOK, names)
}

func (p *panel) add(w http.ResponseWriter, r *http.Request) {
	var input struct{ Name string }
	body := http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !username.MatchString(input.Name) {
		http.Error(w, "Use a lowercase username of 1–32 characters.", http.StatusBadRequest)
		return
	}
	p.change(w, r, "add", input.Name)
}

func (p *panel) revoke(w http.ResponseWriter, r *http.Request) {
	p.change(w, r, "remove", r.PathValue("name"))
}

func (p *panel) access(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "enable" && action != "disable" {
		http.NotFound(w, r)
		return
	}
	p.change(w, r, action, r.PathValue("name"))
}

func (p *panel) rename(w http.ResponseWriter, r *http.Request) {
	name := readUsername(w, r)
	if name == "" {
		return
	}
	p.change(w, r, "rename", r.PathValue("name"), name)
}

func readUsername(w http.ResponseWriter, r *http.Request) string {
	var input struct{ Name string }
	body := http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !username.MatchString(input.Name) {
		http.Error(w, "Use 1-32 lowercase letters, digits, underscores or hyphens. Start with a letter.", http.StatusBadRequest)
		return ""
	}
	return input.Name
}

func (p *panel) change(w http.ResponseWriter, r *http.Request, action, name string, extra ...string) {
	if !username.MatchString(name) {
		http.Error(w, "Invalid username.", http.StatusBadRequest)
		return
	}
	args := append([]string{action, name}, extra...)
	if id := r.Header.Get("X-Panel-Operation"); id != "" {
		p.startOperation(w, r, id, args)
		return
	}

	_, err := p.command(args...)
	if err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) transportProfiles(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !username.MatchString(name) {
		http.Error(w, "Invalid user.", http.StatusBadRequest)
		return
	}

	links, err := p.userProfiles(name, "")
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, links)
}

func (p *panel) link(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	route := r.PathValue("route")
	if !username.MatchString(name) || !username.MatchString(route) {
		http.Error(w, "Invalid user or route.", http.StatusBadRequest)
		return
	}
	if route == "routes" {
		_, err := p.userProfiles(name, "relay")
		if err != nil && err.Error() != "Unknown route: relay" {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"relay": err == nil})
		return
	}

	links, err := p.userProfiles(name, route)
	if err != nil && strings.HasPrefix(err.Error(), "Unknown route: ") {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if err != nil {
		writeError(w, err)
		return
	}
	if len(links) == 0 {
		http.Error(w, "Unexpected link export.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"link": links[0].Link})
}

func (p *panel) userProfiles(name, route string) ([]profiles.Profile, error) {
	stack, err := stackstate.Read(p.root)
	if err != nil {
		return nil, err
	}
	account, err := stackstate.FindAccount(stack.Accounts, name)
	if err != nil {
		return nil, err
	}
	return profiles.ForAccount(stack.Catalog, account, route)
}

func (p *panel) command(args ...string) (string, error) {
	// Allow ctl to finish its transaction even if the browser disconnects.
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	commandArgs := append([]string{"user"}, args...)
	cmd := p.ctlCommand(ctx, commandArgs...)
	output, err := cmd.Output()
	if err == nil {
		return string(output), nil
	}

	if ctx.Err() == context.DeadlineExceeded {
		log.Printf("ctl user %s: command timed out", args[0])
		return "", errors.New("The stack command timed out. Refresh the user list before retrying.")
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		message := strings.TrimSpace(string(exit.Stderr))
		for _, prefix := range []string{"Error: User already exists:", "Error: Unknown user:", "Error: Unknown route:", "Error: Cannot remove the last user", "Error: Keep at least one enabled user", "Error: User is disabled:", "Error: Another setup is running"} {
			if strings.HasPrefix(message, prefix) {
				return "", errors.New(strings.TrimPrefix(message, "Error: "))
			}
		}
	}
	log.Printf("ctl user %s: %v", args[0], err)
	return "", errors.New("The stack command failed. Check the stack from its terminal.")
}

func (p *panel) ctlCommand(ctx context.Context, args ...string) *exec.Cmd {
	commandArgs := append([]string{"ctl"}, args...)
	cmd := exec.CommandContext(ctx, p.shell, commandArgs...)
	cmd.Cancel = func() error {
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = commandGrace
	cmd.Dir = p.root
	if len(args) >= 2 && args[0] == "route" && (args[1] == "create-to-protocols" || args[1] == "enable-protocols" || args[1] == "replace-protocols" || args[1] == "adopt-master") {
		cmd.Env = append(os.Environ(), "CTL_VERIFIED_PROTOCOL_ROUTE=1")
	}
	if len(args) == 3 && args[0] == "route" && args[1] == "remove" {
		cmd.Env = append(os.Environ(), "CTL_LOCAL_ROUTE_REMOVE=1")
	}
	return cmd
}

func writeError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusConflict)
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(value)
}

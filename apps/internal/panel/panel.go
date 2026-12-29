// Package panel serves the administration UI and coordinates controller requests.
package panel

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
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

//go:embed web
var assets embed.FS

const commandTimeout = 30 * time.Second

var username = regexp.MustCompile("^[a-z][a-z0-9_-]{0,31}$")

type panel struct {
	root           string
	mu             sync.Mutex
	sessions       sessions
	changes        changes
	enrollment     *relayEnrollment
	policies       *policyService
	healthMu       sync.Mutex
	healthRevision string
	health         map[string]routeHealth
}

// Run starts the controller HTTP server with the supplied command-line settings.
func Run(args []string) error {
	flags := flag.NewFlagSet("panel", flag.ContinueOnError)
	root := flags.String("stack", ".", "controller state directory")
	flags.String("shell", "sh", "legacy option retained for compatibility")
	port := flags.Uint("port", 8090, "HTTP port (0 picks a free port)")
	bind := flags.String("bind", "127.0.0.1", "IPv4 bind address")
	publicHost := flags.String("public-host", "", "optional public hostname used by the HTTPS reverse proxy")
	enrollmentURL := flags.String("relay-enrollment-url", "", "public HTTPS relay enrollment endpoint")
	gateway := flags.String("relay-gateway", "", "shared relay gateway host and port")
	gatewayName := flags.String("relay-gateway-name", "", "gateway certificate DNS name")
	nodeImage := flags.String("node-image", os.Getenv("OREM_NODE_IMAGE"), "trusted node image repository")
	relayImage := flags.String("relay-image", "", "registry image for enrolled relays")
	relayArchive := flags.String("relay-image-archive", "", "optional HTTPS Docker image archive")
	relayArchiveHash := flags.String("relay-image-sha256", "", "optional SHA-256 of the Docker image archive")
	exitSigner := flags.String("exit-policy-key", os.Getenv("EXIT_POLICY_KEY"), "optional hex Ed25519 signing key for exit policies")
	probeCA := flags.String("relay-probe-ca", "", "optional CA for checking public relay TLS")
	if err := flags.Parse(args); err != nil {
		return err
	}

	if *nodeImage != "" && !nodepolicy.ValidRepository(*nodeImage) {
		return errors.New("invalid node image repository")
	}
	if *nodeImage == nodepolicy.DefaultNodeImage {
		*nodeImage = ""
	}
	rootPath, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	runtimeLock, err := controller.HoldRuntime(rootPath)
	if err != nil {
		return fmt.Errorf("starting controller: %w", err)
	}
	defer runtimeLock.Close()
	listener, err := net.Listen("tcp4", net.JoinHostPort(*bind, fmt.Sprint(*port)))
	if err != nil {
		return err
	}
	defer listener.Close()
	address := listener.Addr().String()
	enrollment, err := configureEnrollment(*enrollmentURL, *gateway, *gatewayName, *relayImage, *relayArchive, *relayArchiveHash,
		filepath.Join(rootPath, ".state", "relay-enrollment"))
	if err != nil {
		return err
	}
	if enrollment != nil {
		enrollment.probeCA = *probeCA
	}
	exits, err := configurePolicies(rootPath, *exitSigner, *publicHost)
	if err != nil {
		return err
	}
	if exits != nil {
		exits.releaseRepository = *nodeImage
	}
	app := &panel{root: rootPath, enrollment: enrollment, policies: exits}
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
	return err
}

func (p *panel) handler(host, publicHost string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", serveAsset("web/index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /orem.svg", serveAsset("web/orem.svg", "image/svg+xml"))
	mux.HandleFunc("GET /panel.css", serveAsset("web/styles/panel.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /fonts.css", serveAsset("web/styles/fonts.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /dialogs.css", serveAsset("web/styles/dialogs.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /interaction.css", serveAsset("web/styles/interaction.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /grouped-dropdown.css", serveAsset("web/styles/grouped-dropdown.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /grouped-dropdown.js", serveAsset("web/scripts/grouped-dropdown.js", "text/javascript; charset=utf-8"))
	for _, name := range []string{"api.js", "panel.js", "setup.js", "nodes.js", "reconnect.js", "routes.js", "users.js", "subscriptions.js", "upgrades.js", "session.js"} {
		mux.HandleFunc("GET /"+name, serveAsset("web/scripts/"+name, "text/javascript; charset=utf-8"))
	}
	mux.HandleFunc("GET /users.css", serveAsset("web/styles/users.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /subscription-appearance.js", serveAsset("web/scripts/subscription-appearance.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /qrcode.js", serveAsset("web/scripts/qrcode.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /relay-command.js", serveAsset("web/scripts/relay-command.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /topology.css", serveAsset("web/styles/topology.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /topology-camera.js", serveAsset("web/scripts/topology-camera.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /topology.js", serveAsset("web/scripts/topology.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /session", p.sessionStatus)
	mux.HandleFunc("POST /session", p.signIn)
	mux.HandleFunc("POST /logout", p.signOut)
	mux.HandleFunc("GET /details", p.details)
	mux.HandleFunc("POST /users/{name}/subscription-protocol", p.subscriptionProtocol)
	mux.HandleFunc("GET /setup", p.setup)
	mux.HandleFunc("GET /setup/subscription-appearance", p.subscriptionAppearance)
	mux.HandleFunc("POST /setup/subscription-appearance", p.subscriptionAppearance)
	mux.HandleFunc("GET /setup/health", p.healthStatus)
	mux.HandleFunc("POST /setup/routes", p.saveRoute)
	mux.HandleFunc("POST /setup/protocols", p.saveProtocolSwitches)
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
	if p.policies != nil {
		mux.HandleFunc("GET /setup/exits", p.policies.list)
		mux.HandleFunc("GET /setup/upgrades", p.policies.getUpgrades)
		mux.HandleFunc("GET /setup/releases", p.policies.listPublishedVersions)
		mux.HandleFunc("GET /setup/releases/{version}", p.policies.getPublishedDigest)
		mux.HandleFunc("POST /setup/upgrades", p.policies.startUpgrades)
		mux.HandleFunc("POST /setup/exits/{id}", p.policies.register)
		mux.HandleFunc("POST /setup/nodes/{id}", p.registerNode)
		mux.HandleFunc("GET /setup/exits/{id}", p.policies.status)
		mux.HandleFunc("GET /exit-policy/{id}", p.policies.serve)
		mux.HandleFunc("POST /exit-policy/{id}/enroll", p.policies.enrollNode)
		mux.HandleFunc("POST /exit-policy/{id}/traffic", p.policies.receiveTraffic)
		mux.HandleFunc("POST /setup/relays/{id}", p.registerRelay)
		mux.HandleFunc("POST /setup/relays/{id}/upstream", p.policies.setRelayUpstream)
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
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'")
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
	page, err := assets.ReadFile("web/not-found.html")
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
		Name                          string   `json:"name"`
		DisabledSubscriptionProtocols []string `json:"disabledSubscriptionProtocols"`
		Enabled                       bool     `json:"enabled"`
		Created                       string   `json:"created,omitempty"`
		Routes                        []string `json:"routes,omitempty"`
		TrafficBytes                  *uint64  `json:"trafficBytes,omitempty"`
	}
	stack, err := stackstate.Read(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	traffic := map[string]uint64(nil)
	if p.policies != nil && p.policies.traffic != nil {
		report, updated := p.policies.traffic.Snapshot()
		if !updated.IsZero() {
			traffic = report.Bytes
		}
	}
	users := make([]user, 0, len(stack.Accounts))
	for _, a := range stack.Accounts {
		record := user{Name: a.Name, Enabled: a.Enabled(), Created: a.Created}
		record.DisabledSubscriptionProtocols, err = p.subscriptionPreferences(a.Login)
		if err != nil {
			writeError(w, err)
			return
		}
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
	var statuses []nodeStatus
	if p.policies != nil {
		statuses, err = p.policies.statuses()
		topology.NodeRegistration = true
		topology.NodeStatusUnavailable = err != nil
		for _, status := range statuses {
			if status.ProtocolPending {
				topology.ProtocolPending = append(topology.ProtocolPending, status.ID)
			}
			if status.ProtocolUpgrade {
				topology.ProtocolUpgrade = append(topology.ProtocolUpgrade, status.ID)
			}
		}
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
	links, err := profiles.ForAccount(stack.Catalog, account, route)
	if err != nil {
		return nil, err
	}
	appearance, err := profiles.ReadAppearance(p.root)
	if err != nil {
		return nil, err
	}
	appearance.Apply(stack.Catalog, links)
	return links, nil
}

func (p *panel) command(args ...string) (string, error) {
	// Complete publication independently of the browser request lifetime.
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(args) < 2 {
		return "", errors.New("Missing user operation")
	}
	return controller.User(p.root, args[0], args[1], args[2:])
}

func (p *panel) routeCommand(ctx context.Context, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(args) < 2 || args[0] != "route" {
		return "", errors.New("Missing route operation")
	}
	return controller.Route(p.root, args[1], args[2:])
}

func writeError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusConflict)
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(value)
}

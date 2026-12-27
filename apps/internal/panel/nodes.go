package panel

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/links"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type registeredNode struct {
	Address           netip.Addr `json:"address"`
	PrivateAddress    netip.Addr `json:"privateAddress"`
	LinkPort          uint16     `json:"linkPort"`
	PublicKey         string     `json:"publicKey,omitempty"`
	InvitationHash    string     `json:"invitationHash,omitempty"`
	InvitationExpires time.Time  `json:"invitationExpires,omitempty"`
	ExitHost          string     `json:"exitHost,omitempty"`
	ExitStateDir      string     `json:"exitStateDir,omitempty"`
	ExitTLSDir        string     `json:"exitTLSDir,omitempty"`
	Ingress           string     `json:"ingress,omitempty"`
	WebUpstream       string     `json:"webUpstream,omitempty"`
	LegacyRoot        string     `json:"legacyRoot,omitempty"`
	GatewayName       string     `json:"gatewayName,omitempty"`
	GatewayPort       uint16     `json:"gatewayPort,omitempty"`
	FirstPort         uint16     `json:"firstPort,omitempty"`
	LastPort          uint16     `json:"lastPort,omitempty"`
}

func (p *panel) registerNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var input struct {
		Address     netip.Addr `json:"address"`
		LinkPort    uint16     `json:"linkPort"`
		FirstPort   uint16     `json:"firstPort"`
		LastPort    uint16     `json:"lastPort"`
		GatewayPort uint16     `json:"gatewayPort"`
		StateDir    string     `json:"stateDir"`
		ExitHost    string     `json:"exitHost"`
		TLSDir      string     `json:"tlsDir"`
		Ingress     string     `json:"ingress"`
		WebUpstream string     `json:"webUpstream"`
		LegacyRoot  string     `json:"legacyRoot"`
		GatewayName string     `json:"gatewayName"`
		Users       []string   `json:"users"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	fieldError := func(field, message string) {
		w.Header().Set("X-OREM-Field", field)
		http.Error(w, message, http.StatusBadRequest)
	}
	switch {
	case err != nil || decoder.Decode(new(any)) != io.EOF || p.enrollment == nil || p.exits.publicHost == "":
		http.Error(w, "Invalid node registration request or enrollment is unavailable.", http.StatusBadRequest)
		return
	case !nodes.ValidID(id):
		fieldError("id", "Use a lowercase letter followed by lowercase letters, digits or hyphens. Local and direct are reserved.")
		return
	case !input.Address.Is4() || input.Address.IsUnspecified() || input.Address.IsMulticast() || links.Pool.Contains(input.Address):
		fieldError("address", "Enter an IPv4 address outside OREM's private link range.")
		return
	case !links.ValidPort(input.LinkPort):
		fieldError("link-port", "Use UDP 443 or a port from 1024 to 65535.")
		return
	case input.ExitHost != "" && !nodes.ValidHost(input.ExitHost):
		fieldError("exit-host", "Enter a valid DNS hostname for this exit.")
		return
	case input.GatewayPort != 0 && len(input.Users) == 0:
		fieldError("exit-users", "Select at least one user.")
		return
	}
	// Validate all installer settings before issuing the one-time registration response.
	registration := nodes.Registration{ID: id, PolicyURL: "https://" + p.exits.publicHost + "/exit-policy/" + id, Token: strings.Repeat("a", 64), PublicKey: strings.Repeat("b", 64), FirstPort: input.FirstPort, LastPort: input.LastPort, GatewayPort: input.GatewayPort, StateDir: input.StateDir, ExitHost: input.ExitHost, TLSDir: input.TLSDir, Ingress: input.Ingress, WebUpstream: input.WebUpstream, LegacyRoot: input.LegacyRoot, GatewayName: input.GatewayName}
	if input.LegacyRoot != "" {
		if input.ExitHost == p.exits.publicHost {
			_, port, err := net.SplitHostPort(p.enrollment.Gateway)
			if err != nil || port != strconv.Itoa(int(input.GatewayPort)) || p.enrollment.GatewayName == "" {
				http.Error(w, "Master migration must retain the existing relay gateway port and certificate name.", http.StatusConflict)
				return
			}
			input.GatewayName = p.enrollment.GatewayName
		} else if input.GatewayName != input.ExitHost {
			http.Error(w, "Remote exit migration must retain the existing gateway certificate name.", http.StatusConflict)
			return
		}
		registration.GatewayName = input.GatewayName
		registration.PublicGateway = input.Address
	}
	if err = registration.ValidateWebUpstream(); err != nil {
		fieldError("web-upstream", err.Error())
		return
	}
	if err = registration.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if input.GatewayPort == 0 && len(input.Users) != 0 {
		fieldError("exit-users", "Only exits can grant user access.")
		return
	}
	p.exits.mu.Lock()
	defer p.exits.mu.Unlock()
	record := registeredExit{Node: &registeredNode{Address: input.Address, LinkPort: input.LinkPort, GatewayPort: input.GatewayPort, ExitHost: input.ExitHost, ExitStateDir: input.StateDir, ExitTLSDir: input.TLSDir, Ingress: input.Ingress, WebUpstream: input.WebUpstream, LegacyRoot: input.LegacyRoot, GatewayName: input.GatewayName, FirstPort: input.FirstPort, LastPort: input.LastPort}}
	if input.FirstPort != 0 {
		record.Relay = &nodepolicy.RelayConfig{Route: id, Address: input.Address.String()}
	}
	if input.GatewayPort != 0 {
		if input.ExitHost != "" {
			statuses, err := p.exits.statusesLocked()
			if err != nil {
				http.Error(w, "Node registry unavailable.", http.StatusServiceUnavailable)
				return
			}
			for _, status := range statuses {
				if status.ID != id && status.ExitHost == input.ExitHost {
					w.Header().Set("X-OREM-Field", "exit-host")
					http.Error(w, "This exit hostname is already registered.", http.StatusConflict)
					return
				}
			}
		}
		rows, err := os.ReadFile(p.exits.registry)
		if err != nil {
			http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
			return
		}
		record.Logins = usernamesForExit(string(rows), input.Users)
		if len(record.Logins) != len(input.Users) {
			w.Header().Set("X-OREM-Field", "exit-users")
			http.Error(w, "Unknown or duplicate user.", http.StatusBadRequest)
			return
		}
	}
	previous, err := p.exits.load(id)
	if err == nil && input.LegacyRoot != "" && (previous.Node == nil || previous.Node.LegacyRoot != "") {
		accounts, readErr := stackstate.LoadAccounts(p.exits.registry)
		if readErr != nil {
			http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
			return
		}
		var current []string
		for _, account := range accounts {
			if slices.Contains(previous.Logins, account.Login) {
				current = append(current, account.Login)
			}
		}
		if !slices.Equal(current, record.Logins) {
			http.Error(w, "Legacy exit migration must retain its registered users.", http.StatusConflict)
			return
		}
		// Keep historical membership IDs even when the account was deleted.
		record.Logins = previous.Logins
	}
	if err == nil && previous.Node == nil && previous.Relay == nil && input.LegacyRoot != "" {
		routes, readErr := controller.ReadExitRoutes(p.exits.registry)
		if readErr != nil || routes[id].Host != input.ExitHost || previous.RelayPort != input.GatewayPort {
			http.Error(w, "Legacy exit migration must retain its hostname and gateway port.", http.StatusConflict)
			return
		}
		address, err := p.exits.allocateLinkAddress(input.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		record.Node.PrivateAddress = address
	} else if err == nil {
		node := previous.Node
		if node == nil || node.PublicKey != "" || node.Address != input.Address || node.LinkPort != input.LinkPort || node.GatewayPort != input.GatewayPort || node.ExitHost != input.ExitHost || node.ExitHost != "" && (node.ExitStateDir != input.StateDir || node.ExitTLSDir != input.TLSDir || node.Ingress != input.Ingress || node.WebUpstream != input.WebUpstream || node.LegacyRoot != input.LegacyRoot || node.GatewayName != input.GatewayName) || node.FirstPort != input.FirstPort || node.LastPort != input.LastPort || !slices.Equal(previous.Logins, record.Logins) {
			w.Header().Set("X-OREM-Field", "id")
			http.Error(w, "This node ID is already registered.", http.StatusConflict)
			return
		}
		record = previous
	} else if errors.Is(err, os.ErrNotExist) {
		address, err := p.exits.allocateLinkAddress(input.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		record.Node.PrivateAddress = address
	} else {
		http.Error(w, "Node registry unavailable.", http.StatusServiceUnavailable)
		return
	}

	identity, err := p.exits.newRegistration(id, record)
	if err != nil {
		http.Error(w, "Could not register node.", http.StatusServiceUnavailable)
		return
	}
	registration.Token, registration.PublicKey = identity.Token, identity.PublicKey
	registration.UpgradeRepository = p.exits.releaseRepository
	command, err := nodeInstallCommand(registration, p.enrollment)
	if err != nil {
		http.Error(w, "Could not prepare installer.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		ID      string `json:"id"`
		Command string `json:"command"`
	}{id, command})
}

func shellWord(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func nodeInstallCommand(registration nodes.Registration, enrollment *relayEnrollment) (string, error) {
	data, err := json.Marshal(registration)
	if err != nil {
		return "", err
	}
	var script strings.Builder
	script.WriteString("sh <<'OREM_INSTALL'\nset -eu\numask 077\nscratch=$(mktemp -d)\ntrap 'rm -f -- \"$scratch/node\" \"$scratch/image.tar\" \"$scratch/orem-caddy\" \"$scratch/orem-auth\" \"$scratch/orem-uot\" \"$scratch/orem-xray\" \"$scratch/orem-hysteria\" \"$scratch/connect.caddy\" \"$scratch/egress.json\"; rmdir -- \"$scratch\"' EXIT\n")
	script.WriteString("if [ \"$(id -u)\" -ne 0 ]; then printf '%s\\n' 'Run as root.' >&2; exit 1; fi\n")
	script.WriteString("if ! command -v docker >/dev/null 2>&1; then\n  apt-get update\n  apt-get install -y --no-install-recommends docker.io ca-certificates curl\n  systemctl enable --now docker\nfi\n")
	if enrollment.ArchiveURL != "" {
		fmt.Fprintf(&script, "curl --proto '=https' -fsS -o \"$scratch/image.tar\" %s\nprintf '%%s  %%s\\n' %s \"$scratch/image.tar\" | sha256sum --check --status\ndocker load -i \"$scratch/image.tar\"\n", shellWord(enrollment.ArchiveURL), shellWord(enrollment.ArchiveHash))
	} else {
		fmt.Fprintf(&script, "docker image inspect %s >/dev/null 2>&1 || docker pull %s\n", shellWord(enrollment.Image), shellWord(enrollment.Image))
	}
	if registration.ExitHost != "" {
		for _, asset := range []string{"orem-caddy", "orem-auth", "orem-uot", "orem-xray", "orem-hysteria", "connect.caddy", "egress.json"} {
			fmt.Fprintf(&script, "docker run --rm --network none --entrypoint cat %s /usr/local/share/orem/%s > \"$scratch/%s\"\n", shellWord(enrollment.Image), asset, asset)
		}
	}
	fmt.Fprintf(&script, "docker run --rm --network none --entrypoint cat %s /usr/local/bin/route-relay > \"$scratch/node\"\nchmod 700 \"$scratch/node\"\n\"$scratch/node\" install <<'OREM_REGISTRATION'\n%s\nOREM_REGISTRATION\nOREM_INSTALL\n", shellWord(enrollment.Image), data)
	return script.String(), nil
}

// allocateLinkAddress runs under the registration lock and reserves one /16 address per node.
func (p *exitPolicies) allocateLinkAddress(public netip.Addr) (netip.Addr, error) {
	files, err := os.ReadDir(p.dir)
	if err != nil {
		return netip.Addr{}, err
	}
	used := make(map[netip.Addr]bool)
	for _, file := range files {
		id, ok := strings.CutSuffix(file.Name(), ".registration")
		if !ok {
			continue
		}
		record, err := p.load(id)
		if err != nil {
			return netip.Addr{}, err
		}
		if record.Node == nil {
			continue
		}
		if record.Node.Address == public {
			return netip.Addr{}, errors.New("This host is already registered")
		}
		used[record.Node.PrivateAddress] = true
	}
	for address := netip.MustParseAddr("10.247.1.1"); links.Pool.Contains(address); address = address.Next() {
		if !used[address] && address != netip.MustParseAddr("10.247.255.255") {
			return address, nil
		}
	}
	return netip.Addr{}, errors.New("Private link address pool exhausted")
}

func (p *exitPolicies) linkRoutes() (map[string][]string, error) {
	routes := make(map[string][]string)
	raw, err := os.ReadFile(filepath.Join(p.dir, "links.json"))
	if errors.Is(err, os.ErrNotExist) {
		return routes, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &routes)
	if routes == nil {
		routes = make(map[string][]string)
	}
	return routes, err
}

func (p *exitPolicies) saveLinks(routes map[string][]string) error {
	data, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(p.dir, "links.json"), data)
}

// linksFor compiles the union of adjacent peers required by current route plans.
// Calls are serialized by the policy lock.
func (p *exitPolicies) linksFor(id string, record registeredExit) (*nodepolicy.LinkConfig, error) {
	routes, err := p.linkRoutes()
	if err != nil {
		return nil, err
	}
	protocols, err := p.protocolPaths()
	if err != nil {
		return nil, err
	}
	disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
	if err != nil {
		return nil, err
	}
	peers := make(map[string]bool)
	for route, path := range routes {
		if p.mtlsDownstreamReady(route, path) && p.mtlsApplied(path[0], route) {
			protocol, exists := protocols[route]
			if !exists || protocol.Engine.HysteriaPort == 0 || !disabled.Enabled(stackstate.Hysteria2) {
				continue
			}
		}
		index := slices.Index(path, id)
		if index < 0 {
			continue
		}
		if index > 0 {
			peers[path[index-1]] = true
		}
		if index+1 < len(path) {
			peers[path[index+1]] = true
		}
	}
	config := &nodepolicy.LinkConfig{Address: record.Node.PrivateAddress, Port: record.Node.LinkPort}
	for peer := range peers {
		other, err := p.load(peer)
		if err != nil || other.Node == nil || !links.ValidKey(other.Node.PublicKey) {
			return nil, errors.New("private peer identity unavailable")
		}
		config.Peers = append(config.Peers, nodepolicy.LinkPeer{Node: peer, Address: other.Node.PrivateAddress, Endpoint: netip.AddrPortFrom(other.Node.Address, other.Node.LinkPort), PublicKey: other.Node.PublicKey})
	}
	slices.SortFunc(config.Peers, func(a, b nodepolicy.LinkPeer) int { return strings.Compare(a.Node, b.Node) })
	return config, links.Validate(*config)
}

// privatePath returns private addresses for a fully enrolled route. Legacy routes
// retain their existing transport. A mixed new/legacy path cannot bypass the mesh.
func (p *exitPolicies) privatePath(route string, path []string, prepare bool) (map[string]netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	addresses := make(map[string]netip.Addr)
	seen := make(map[string]bool)
	for _, id := range path {
		if seen[id] {
			return nil, errors.New("a route cannot visit the same node twice")
		}
		seen[id] = true
		if id == "local" {
			continue
		}
		record, err := p.load(id)
		if err != nil {
			return nil, err
		}
		if record.Node == nil {
			continue
		}
		if !p.online(id) || !links.ValidKey(record.Node.PublicKey) {
			return nil, fmt.Errorf("node %s has not enrolled its private identity", id)
		}
		addresses[id] = record.Node.PrivateAddress
	}
	if len(addresses) == 0 {
		return nil, nil
	}
	if len(addresses) != len(path) {
		return nil, errors.New("all nodes on a private route must support private links")
	}
	routes, err := p.linkRoutes()
	if err != nil {
		return nil, err
	}
	if previous, exists := routes[route]; exists {
		if !slices.Equal(previous, path) {
			return nil, errors.New("private route is already reserved for a different path")
		}
		return addresses, nil
	}
	if !prepare {
		return nil, errors.New("prepare private links first")
	}
	routes[route] = slices.Clone(path)
	return addresses, p.saveLinks(routes)
}

// waitNodePlans waits for signed configuration, not for a WireGuard handshake.
func (p *exitPolicies) waitNodePlans(ctx context.Context, path []string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pending := ""
		p.mu.Lock()
		for _, id := range path {
			record, err := p.load(id)
			if err != nil || record.Node == nil {
				pending = id
				break
			}
			desired, err := p.linksFor(id, record)
			saved, readErr := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			if err != nil || readErr != nil || !nodepolicy.EqualLinks(desired, saved.Links) || record.Applied != saved.Version || !p.online(id) {
				pending = id
				break
			}
		}
		p.mu.Unlock()
		if pending == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("node %s has not applied its route resources", pending)
		case <-ticker.C:
		}
	}
}

// removeLinks runs under the policy lock after route listeners are retired.
func (p *exitPolicies) removeLinks(route string) error {
	if err := p.removeProtocols(route); err != nil {
		return err
	}
	routes, err := p.linkRoutes()
	if err != nil {
		return err
	}
	if _, ok := routes[route]; !ok {
		return nil
	}
	delete(routes, route)
	return p.saveLinks(routes)
}

// enrollNode binds the invitation to the agent's locally generated key and
// bearer hash. Repeating the same redemption is safe after a lost response.
func (p *exitPolicies) enrollNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := r.Header.Values("Authorization")
	if !nodes.ValidID(id) || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	var input struct {
		PublicKey string `json:"publicKey"`
		TokenHash string `json:"tokenHash"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !links.ValidKey(input.PublicKey) || !archiveDigest.MatchString(input.TokenHash) {
		http.Error(w, "Invalid node identity.", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(id)
	inviteHash := hashExitToken(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil || record.Node == nil || subtle.ConstantTimeCompare([]byte(record.Node.InvitationHash), []byte(inviteHash)) != 1 {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	if record.Node.PublicKey != "" {
		if record.Node.PublicKey == input.PublicKey && subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(input.TokenHash)) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "Invitation already redeemed.", http.StatusConflict)
		return
	}
	if !time.Now().Before(record.Node.InvitationExpires) {
		http.Error(w, "Invitation expired.", http.StatusGone)
		return
	}
	record.Node.PublicKey = input.PublicKey
	record.TokenHash = input.TokenHash
	raw, err := json.Marshal(record)
	if err != nil || nodepolicy.WritePrivate(p.registration(id), raw) != nil {
		http.Error(w, "Could not persist node identity.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

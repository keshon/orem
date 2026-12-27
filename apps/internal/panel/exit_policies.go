package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/links"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
	"github.com/keshon/orem/apps/internal/stackstate"
	"github.com/keshon/orem/apps/internal/telemetry"
)

var exitID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type exitPolicies struct {
	releaseRepository string
	mu                sync.Mutex
	dir               string
	registry          string
	publicHost        string
	key               ed25519.PrivateKey
	probeKey          []byte
	traffic           *telemetry.Ledger
	staged            *stagedReconnect
	recovering        map[string]bool
	policyRecovery    map[string]bool
	seen              map[string]time.Time
	portReports       map[string][]uint16
	retiring          map[string]bool
}

const nodeFreshness = 45 * time.Second

type stagedReconnect struct {
	exitID        string
	grants        map[string]string
	logicalIDs    map[string]string
	routes        []string
	version       uint64
	probeRegistry string
	direct        bool
}

type registeredExit struct {
	Node                 *registeredNode `json:"node,omitempty"`
	TokenHash            string
	Logins               []string
	Applied              uint64
	Published            uint64
	RelayPort            uint16
	RelayVersion         uint64
	RelayControl         string
	Relay                *nodepolicy.RelayConfig
	PublishedUpstream    string
	AppliedUpstream      string
	PublishedPreparation string
	PreparedFor          string
	PreparationExpires   time.Time
	ListenerPorts        string
	ListenerExit         string
	PublishedListener    string
	MultiListener        bool
	Protocols            bool              `json:"protocols,omitempty"`
	MTLSGenerations      map[string]string `json:"streamRoutes,omitempty"`
	SupportsMTLS         bool              `json:"streams,omitempty"`
	ProtocolSwitches     bool              `json:"protocolSwitches,omitempty"`
	SoftwareVersion      string            `json:"softwareVersion,omitempty"`
	UpgradeCapable       bool              `json:"upgradeCapable,omitempty"`
	UpgradeRepository    string            `json:"upgradeRepository,omitempty"`
	ListenerExits        map[uint16]string
	PublishedListeners   map[uint16]string
}

func configureExitPolicies(root, keyPath, publicHost string) (*exitPolicies, error) {
	if keyPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid exit policy signing key")
	}
	dir := filepath.Join(root, ".state", "exit-policy")
	err = os.MkdirAll(dir, 0700)
	if err != nil {
		return nil, err
	}
	probeKey, err := loadProbeKey(dir)
	if err != nil {
		return nil, err
	}
	traffic, err := telemetry.Open(filepath.Join(dir, "traffic.json"))
	if err != nil {
		return nil, err
	}
	policies := &exitPolicies{dir: dir, publicHost: publicHost, registry: filepath.Join(root, ".state", "users"), key: key, probeKey: probeKey, traffic: traffic, recovering: make(map[string]bool)}
	raw, err = os.ReadFile(filepath.Join(dir, controller.PolicyRecoveryFile))
	if err == nil {
		err = json.Unmarshal(raw, &policies.policyRecovery)
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		id, staged := strings.CutSuffix(entry.Name(), ".stage")
		if staged && exitID.MatchString(id) {
			// A verification that lost its controller cannot commit. The next
			// policy is derived solely from the persisted route catalog.
			policies.recovering[id] = true
		}
	}
	return policies, nil
}

func (p *exitPolicies) register(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !exitID.MatchString(id) || id == "local" {
		http.Error(w, "Invalid exit ID.", http.StatusBadRequest)
		return
	}
	var request struct {
		Users []string `json:"users"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	err := decoder.Decode(&request)
	if err != nil || decoder.Decode(new(any)) != io.EOF || len(request.Users) == 0 {
		http.Error(w, "Select users for this exit.", http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	path := p.registration(id)
	_, err = os.Stat(path)
	if !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "Exit already registered or registry unavailable.", http.StatusConflict)
		return
	}
	rows, err := os.ReadFile(p.registry)
	if err != nil {
		http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	logins := usernamesForExit(string(rows), request.Users)
	if len(logins) != len(request.Users) {
		http.Error(w, "Unknown or duplicate user.", http.StatusBadRequest)
		return
	}
	p.issueRegistration(w, id, registeredExit{Logins: logins})
}

// issueRegistration runs under the registry lock and publishes a new identity once.
func (p *exitPolicies) issueRegistration(w http.ResponseWriter, id string, record registeredExit) {
	registration, err := p.newRegistration(id, record)
	if err != nil {
		http.Error(w, "Could not register the node.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, registration)
}

func (p *exitPolicies) newRegistration(id string, record registeredExit) (nodes.Registration, error) {
	random := make([]byte, 32)
	_, err := rand.Read(random)
	if err != nil {
		return nodes.Registration{}, err
	}
	token := hex.EncodeToString(random)
	if record.Node != nil {
		record.Node.InvitationHash = hashExitToken(token)
		record.Node.InvitationExpires = time.Now().Add(30 * time.Minute)
		record.TokenHash = ""
	} else {
		record.TokenHash = hashExitToken(token)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nodes.Registration{}, err
	}
	err = nodepolicy.WritePrivate(p.registration(id), data)
	if err != nil {
		return nodes.Registration{}, err
	}
	public := p.key.Public().(ed25519.PublicKey)
	policyURL := ""
	if p.publicHost != "" {
		policyURL = "https://" + p.publicHost + "/exit-policy/" + id
	}
	return nodes.Registration{ID: id, Token: token, PublicKey: hex.EncodeToString(public), PolicyURL: policyURL}, nil
}

func (r registeredExit) isExit() bool { return r.Relay == nil || r.Node != nil && len(r.Logins) > 0 }

type exitStatus struct {
	Exit            bool                    `json:"exit,omitempty"`
	ExitHost        string                  `json:"exitHost,omitempty"`
	GatewayName     string                  `json:"gatewayName,omitempty"`
	PrivateAddress  string                  `json:"privateAddress,omitempty"`
	ID              string                  `json:"id"`
	Applied         uint64                  `json:"applied"`
	Published       uint64                  `json:"published"`
	RelayPort       uint16                  `json:"relayPort,omitempty"`
	Online          bool                    `json:"online"`
	Relay           *nodepolicy.RelayConfig `json:"relay,omitempty"`
	Pending         bool                    `json:"pending,omitempty"`
	ProtocolPending bool                    `json:"protocolPending,omitempty"`
	ProtocolUpgrade bool                    `json:"protocolUpgrade,omitempty"`
	SoftwareVersion string                  `json:"softwareVersion,omitempty"`
	UpgradeCapable  bool                    `json:"upgradeCapable,omitempty"`
	ActiveUpstream  string                  `json:"activeUpstream,omitempty"`
	PreparingFor    string                  `json:"preparingFor,omitempty"`
	PreparedFor     string                  `json:"preparedFor,omitempty"`
	ListenerPorts   string                  `json:"listenerPorts,omitempty"`
	Protocols       bool                    `json:"protocols,omitempty"`
	ReservedPorts   []uint16                `json:"reservedPorts,omitempty"`
}

func (p *exitPolicies) list(w http.ResponseWriter, _ *http.Request) {
	exits, err := p.statuses()
	if err != nil {
		http.Error(w, "Exit registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	exits = slices.DeleteFunc(exits, func(status exitStatus) bool { return !status.Exit })
	writeJSON(w, http.StatusOK, exits)
}

func (p *exitPolicies) statuses() ([]exitStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statusesLocked()
}

func (p *exitPolicies) statusesLocked() ([]exitStatus, error) {
	files, err := os.ReadDir(p.dir)
	if err != nil {
		return nil, err
	}
	exits := []exitStatus{}
	paths, err := p.protocolPaths()
	if err != nil {
		return nil, err
	}
	disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		id, matches := strings.CutSuffix(file.Name(), ".registration")
		if !matches || !exitID.MatchString(id) {
			continue
		}
		record, err := p.load(id)
		if err != nil {
			return nil, err
		}
		status := exitStatus{ID: id, Exit: record.isExit(), Applied: record.Applied, Published: record.Published, Online: p.online(id)}
		if record.Node != nil {
			status.PrivateAddress = record.Node.PrivateAddress.String()
			status.ExitHost = record.Node.ExitHost
			status.GatewayName = record.Node.GatewayName
			status.Protocols = record.Protocols
			status.SoftwareVersion = record.SoftwareVersion
			status.UpgradeCapable = record.UpgradeCapable && nodepolicy.NodeRepository(record.UpgradeRepository) == nodepolicy.NodeRepository(p.releaseRepository)
		}
		status.Pending = record.Applied != record.Published
		if record.Relay != nil {
			// Setup advertises only the route and upstream. Invitations stay on the private policy channel.
			status.Relay = &nodepolicy.RelayConfig{Route: record.Relay.Route, Upstream: record.Relay.Upstream, Address: record.Relay.Address}
			status.ActiveUpstream = record.AppliedUpstream
			status.PreparedFor = record.PreparedFor
			status.ListenerPorts = record.ListenerPorts
			for _, plan := range record.Relay.ListenerPlans() {
				status.ReservedPorts = append(status.ReservedPorts, plan.Port)
			}
			for _, path := range paths {
				for _, plan := range path.Forwards[id] {
					status.ReservedPorts = append(status.ReservedPorts, plan.Bind.Port())
				}
			}
			slices.Sort(status.ReservedPorts)
			status.ReservedPorts = slices.Compact(status.ReservedPorts)
			if record.Relay.Prepare != nil {
				status.PreparingFor = record.Relay.Prepare.ServerName
			}
			status.Pending = record.Relay.Upstream != record.PublishedUpstream || record.Applied != record.Published
		}
		for _, path := range paths {
			if !slices.Contains(path.Nodes, id) {
				continue
			}
			forwards, engines := effectiveProtocolPolicy(paths, id, disabled)
			saved, err := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			status.ProtocolPending = !status.Online || err != nil || saved.Version != record.Applied || !slices.Equal(saved.Forwards, forwards) || !slices.Equal(saved.Engines, engines)
			status.ProtocolUpgrade = disabled != 0 && len(engines) > 0 && !record.ProtocolSwitches
			break
		}
		if status.Online && record.RelayVersion > 0 && record.Applied >= record.RelayVersion {
			status.RelayPort = record.RelayPort
		}
		exits = append(exits, status)
	}
	return exits, nil
}

func (p *exitPolicies) online(id string) bool {
	return time.Since(p.seen[id]) <= nodeFreshness
}

func (p *exitPolicies) status(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !exitID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Applied uint64 `json:"applied"`
	}{record.Applied})
}

func (p *exitPolicies) serve(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := r.Header.Values("Authorization")
	if !exitID.MatchString(id) || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(id)
	presented := hashExitToken(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil || subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(presented)) != 1 {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	if err := p.cleanupPublishedReplacements(); err != nil {
		log.Printf("retire previous route generation: %v", err)
	}
	record, err = p.load(id)
	if err != nil {
		http.Error(w, "Node registration unavailable.", http.StatusServiceUnavailable)
		return
	}
	var linkConfig *nodepolicy.LinkConfig
	protocolChanged := false
	if record.Node != nil {
		key := r.Header.Get("X-OREM-Link-Key")
		if r.Header.Get("X-OREM-Node") != "1" || !links.ValidKey(key) || record.Node.PublicKey != key {
			http.Error(w, "Node identity does not match the registration.", http.StatusConflict)
			return
		}
		protocols := r.Header.Get("X-OREM-Protocols") == "1"
		switches := r.Header.Get("X-OREM-Protocol-Switches") == "1"
		mtls := r.Header.Get("X-OREM-Streams") == "1" && r.Header.Get("X-OREM-TCP-Peers") == "1"
		if !mtls && record.SupportsMTLS && record.Published > 0 {
			current, readErr := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			if readErr != nil || current.OptionalLinks {
				http.Error(w, "This node requires an mTLS and TCP-peer capable release.", http.StatusConflict)
				return
			}
		}
		ack, _ := strconv.ParseUint(r.Header.Get("X-Applied-Policy"), 10, 64)
		acknowledged := p.acknowledgeMTLS(id, &record, ack)
		protocolChanged = acknowledged || record.Protocols != protocols || record.ProtocolSwitches != switches || record.SupportsMTLS != mtls
		record.SupportsMTLS = mtls
		if protocolChanged {
			raw, saveErr := json.Marshal(record)
			if saveErr == nil {
				saveErr = nodepolicy.WritePrivate(p.registration(id), raw)
			}
			if saveErr != nil {
				http.Error(w, "Could not save transport capability.", http.StatusServiceUnavailable)
				return
			}
		}
		record.Protocols = protocols
		record.ProtocolSwitches = switches
		linkConfig, err = p.linksFor(id, record)
		if err != nil {
			http.Error(w, "Private link configuration unavailable.", http.StatusServiceUnavailable)
			return
		}
	} else if r.Header.Get("X-OREM-Node") != "" {
		http.Error(w, "This registration uses a legacy policy channel.", http.StatusConflict)
		return
	}
	forwards, engines, err := p.protocolPolicy(id)
	if err != nil {
		http.Error(w, "Protocol policy unavailable.", http.StatusServiceUnavailable)
		return
	}
	if record.Relay != nil {
		ports := r.Header.Get("X-Relay-Listen-Ports")
		if record.Node != nil {
			allowed := nodes.Registration{FirstPort: record.Node.FirstPort, LastPort: record.Node.LastPort}
			if ports != allowed.Ports() {
				http.Error(w, "Listener ports do not match registration.", http.StatusConflict)
				return
			}
		}
		if len(ports) > 1024 {
			http.Error(w, "Invalid listener port list.", http.StatusBadRequest)
			return
		}
		multi := r.Header.Get("X-Relay-Multi-Listener") == "1"
		plans := record.Relay.ListenerPlans()
		if !multi && len(record.Relay.Listeners) > 0 {
			http.Error(w, "The relay must support multiple listeners.", http.StatusConflict)
			return
		}
		for _, listener := range plans {
			if !advertisesPort(ports, listener.Port) {
				http.Error(w, "The relay has not enabled the requested listener port.", http.StatusConflict)
				return
			}
		}
		ack, _ := strconv.ParseUint(r.Header.Get("X-Applied-Policy"), 10, 64)
		capabilitiesChanged := record.ListenerPorts != ports || record.MultiListener != multi
		record.ListenerPorts = ports
		record.MultiListener = multi
		plan := record.Relay.Prepare
		if plan != nil && record.PublishedPreparation == plan.ID && ack == record.Published && ack > 0 {
			record.PreparedFor = plan.ServerName
			record.Relay.Prepare = nil
		} else if plan != nil && !time.Now().Before(record.PreparationExpires) {
			record.Relay.Prepare = nil
		}
		if capabilitiesChanged || protocolChanged || plan != nil && record.Relay.Prepare == nil {
			data, err := json.Marshal(record)
			if err != nil || nodepolicy.WritePrivate(p.registration(id), data) != nil {
				http.Error(w, "Could not save the relay preparation result.", http.StatusServiceUnavailable)
				return
			}
		}
		if !record.isExit() {
			p.publish(w, r, record, nodepolicy.Snapshot{Node: id, Relay: record.Relay, Links: linkConfig, Forwards: forwards}, 0, nil)
			return
		}
	}
	if protocolChanged && record.Relay == nil {
		raw, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(p.registration(id), raw) != nil {
			http.Error(w, "Could not save node protocol capability.", http.StatusServiceUnavailable)
			return
		}
	}
	rows, err := os.ReadFile(p.registry)
	if err != nil {
		http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	routes, err := controller.ReadExitRoutes(p.registry)
	if err != nil {
		http.Error(w, "Exit routing unavailable.", http.StatusServiceUnavailable)
		return
	}
	port, _ := strconv.ParseUint(r.Header.Get("X-Relay-Gateway-Port"), 10, 16)
	if record.Node != nil && uint16(port) != record.Node.GatewayPort {
		http.Error(w, "Gateway port does not match registration.", http.StatusConflict)
		return
	}
	if port != 0 && record.RelayControl == "" {
		var secret [32]byte
		_, err = rand.Read(secret[:])
		if err != nil {
			http.Error(w, "Could not provision relay control.", http.StatusServiceUnavailable)
			return
		}
		record.RelayControl = hex.EncodeToString(secret[:])
	}
	route := routes[id]
	if route.ID == "" && record.Node != nil && record.Node.ExitHost != "" && record.Node.WebUpstream != "" {
		catalog, err := stackstate.ReadCatalog(filepath.Dir(filepath.Dir(p.registry)))
		if err != nil {
			http.Error(w, "Master route catalog unavailable.", http.StatusServiceUnavailable)
			return
		}
		if catalog.Master.ID == "" && catalog.Host == record.Node.ExitHost {
			route = controller.MasterProjection(catalog)
		}
	}
	probeRows := p.healthProbeRows(route)
	stage := p.staged
	if stage != nil && stage.exitID == id && port != 0 && route.ID != "" {
		route.RelayMembers = maps.Clone(route.RelayMembers)
		if route.RelayMembers == nil {
			route.RelayMembers = make(map[string]string)
		}
		maps.Copy(route.RelayMembers, stage.grants)
		if len(stage.logicalIDs) > 0 {
			route.LogicalIDs = maps.Clone(route.LogicalIDs)
			if route.LogicalIDs == nil {
				route.LogicalIDs = make(map[string]string)
			}
			maps.Copy(route.LogicalIDs, stage.logicalIDs)
		}
		for _, routeID := range stage.routes {
			if !slices.Contains(route.Relays, routeID) {
				route.Relays = append(route.Relays, routeID)
			}
		}
	}
	registry := string(rows)
	if route.ID == "" {
		registry = filterExitRegistry(registry, record.Logins)
	}
	snapshot := nodepolicy.Snapshot{Node: id, Registry: route.Project(registry, port != 0) + probeRows, Relay: record.Relay, Links: linkConfig, Forwards: forwards, Engines: engines}
	if stage != nil && stage.exitID == id && port != 0 && route.ID != "" {
		snapshot.Registry += stage.probeRegistry
	}
	if port != 0 {
		snapshot.RelayControl = record.RelayControl
		snapshot.RelayRoutes = route.Relays
	}
	p.publish(w, r, record, snapshot, uint16(port), stage)
}

func (p *exitPolicies) publish(w http.ResponseWriter, r *http.Request, record registeredExit, snapshot nodepolicy.Snapshot, port uint16, stage *stagedReconnect) {
	id := snapshot.Node
	snapshot.OptionalLinks = record.SupportsMTLS
	if record.Node != nil && record.Node.ExitHost != "" {
		peers, err := p.tcpNeighbors(id)
		if err != nil {
			http.Error(w, "TCP neighbors unavailable.", http.StatusServiceUnavailable)
			return
		}
		snapshot.TCPPeers = peers
	}
	if record.Relay != nil && record.SupportsMTLS {
		var err error
		snapshot.Relay, err = p.mtlsRelayPlan(id, record.Relay)
		if err != nil {
			http.Error(w, "TCP route unavailable.", http.StatusServiceUnavailable)
			return
		}
	}
	upgradeChanged := false
	if record.Node != nil {
		capable := r.Header.Get("X-OREM-Upgrade") == "1"
		software := r.Header.Get("X-OREM-Software")
		if !nodepolicy.ValidVersion(software) && software != "dev" {
			software = ""
		}
		repository := r.Header.Get("X-OREM-Upgrade-Repository")
		if repository != "" && !nodepolicy.ValidRepository(repository) {
			capable = false
			repository = ""
		}
		upgradeChanged = record.UpgradeCapable != capable || record.SoftwareVersion != software || record.UpgradeRepository != repository
		record.UpgradeRepository = repository
		record.UpgradeCapable, record.SoftwareVersion = capable, software
		var upgradeErr error
		snapshot.Upgrade, upgradeErr = p.upgradePolicy(id, record, r.Header.Get("X-OREM-Upgrade-Status"))
		if upgradeErr != nil {
			http.Error(w, "Upgrade queue unavailable.", http.StatusServiceUnavailable)
			return
		}
	}
	portChanged := record.RelayPort != port
	path := filepath.Join(p.dir, id+".policy")
	var signed []byte
	var version uint64
	floor, floorErr := strconv.ParseUint(r.Header.Get("X-OREM-Policy-High-Water"), 10, 64)
	digest := r.Header.Get("X-OREM-Policy-Digest")
	var err error
	if p.policyRecovery[id] && floorErr == nil && floor > 0 {
		signed, version, err = nodepolicy.RecoverSnapshot(path, snapshot, p.key, floor, digest)
	} else {
		signed, version, err = nodepolicy.UpdateSnapshot(path, snapshot, p.key)
	}
	if err != nil {
		http.Error(w, "Could not publish exit policy.", http.StatusServiceUnavailable)
		return
	}
	ack, err := strconv.ParseUint(r.Header.Get("X-Applied-Policy"), 10, 64)
	previousVersion, previousUpstream := record.Published, record.PublishedUpstream
	changed := record.Published != version || portChanged || upgradeChanged
	if snapshot.Relay != nil {
		listener := ""
		if snapshot.Relay.Listener != nil {
			listener = snapshot.Relay.Listener.Identity.ID
		}
		if record.PublishedListener != listener {
			record.PublishedListener = listener
			changed = true
		}
		published := make(map[uint16]string, len(snapshot.Relay.Listeners))
		for _, plan := range snapshot.Relay.Listeners {
			published[plan.Port] = plan.Identity.ID
		}
		if !maps.Equal(record.PublishedListeners, published) {
			record.PublishedListeners = published
			changed = true
		}
		preparation := ""
		if snapshot.Relay.Prepare != nil {
			preparation = snapshot.Relay.Prepare.ID
		}
		if record.PublishedPreparation != preparation {
			record.PublishedPreparation = preparation
			changed = true
		}
	}
	if snapshot.Relay != nil && record.PublishedUpstream != snapshot.Relay.Upstream {
		record.PublishedUpstream = snapshot.Relay.Upstream
		changed = true
	}
	record.Published = version
	record.RelayPort = port
	if portChanged {
		record.RelayVersion = version
	}
	if err == nil && ack <= version && ack != record.Applied {
		record.Applied = ack
		if snapshot.Relay != nil {
			switch ack {
			case version:
				record.AppliedUpstream = snapshot.Relay.Upstream
			case previousVersion:
				record.AppliedUpstream = previousUpstream
			default:
				record.AppliedUpstream = ""
			}
		}
		changed = true
	}
	if changed {
		data, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(p.registration(id), data) != nil {
			http.Error(w, "Could not save exit acknowledgement.", http.StatusServiceUnavailable)
			return
		}
	}
	if p.seen == nil {
		p.seen = make(map[string]time.Time)
	}
	p.seen[id] = time.Now()
	if p.portReports == nil {
		p.portReports = make(map[string][]uint16)
	}
	delete(p.portReports, id)
	if record.Node != nil {
		if ports, err := parseOccupiedPorts(r.Header.Get("X-OREM-Occupied-Ports")); err == nil {
			p.portReports[id] = ports
		}
	}
	if record.Applied == version {
		p.scheduleRetirements(record, snapshot)
	}
	if err == nil && ack == version && (stage == nil || stage.exitID != id) {
		clearErr := os.Remove(filepath.Join(p.dir, id+".stage"))
		if clearErr == nil || errors.Is(clearErr, os.ErrNotExist) {
			delete(p.recovering, id)
		} else {
			log.Printf("clear interrupted Setup verification for %s: %v", id, clearErr)
		}
	}
	if p.policyRecovery[id] && err == nil && ack == version && floor == version && digest == nodepolicy.Digest(signed) {
		remaining := maps.Clone(p.policyRecovery)
		delete(remaining, id)
		data, saveErr := json.Marshal(remaining)
		if saveErr == nil {
			saveErr = nodepolicy.WritePrivate(filepath.Join(p.dir, controller.PolicyRecoveryFile), data)
		}
		if saveErr != nil {
			log.Printf("save recovered policy acknowledgement for %s: %v", id, saveErr)
		} else {
			p.policyRecovery = remaining
		}
	}
	if stage != nil && stage.exitID == id {
		stage.version = 0
		if port != 0 && (len(snapshot.RelayRoutes) > 0 || stage.direct) {
			stage.version = version
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(signed)
}

func (p *exitPolicies) registration(id string) string {
	return filepath.Join(p.dir, id+".registration")
}

func (p *exitPolicies) load(id string) (registeredExit, error) {
	var record registeredExit
	data, err := os.ReadFile(p.registration(id))
	if err != nil {
		return record, err
	}
	err = json.Unmarshal(data, &record)
	return record, err
}

func usernamesForExit(registry string, names []string) []string {
	var logins []string
	for _, row := range strings.Split(registry, "\n") {
		account := stackstate.ParseAccount(row)
		if account.FieldCount >= 3 && slices.Contains(names, account.Name) {
			logins = append(logins, account.Login)
		}
	}
	return logins
}

func filterExitRegistry(registry string, logins []string) string {
	var rows []string
	for _, row := range strings.Split(registry, "\n") {
		account := stackstate.ParseAccount(row)
		if account.FieldCount >= 3 && slices.Contains(logins, account.Login) {
			rows = append(rows, row+"\n")
		}
	}
	return strings.Join(rows, "")
}

func hashExitToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

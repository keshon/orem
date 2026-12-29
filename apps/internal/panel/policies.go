package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
	"github.com/keshon/orem/apps/internal/stackstate"
	"github.com/keshon/orem/apps/internal/telemetry"
	"github.com/keshon/orem/apps/internal/wireguard"
)

var exitID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type policyService struct {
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

func configurePolicies(root, keyPath, publicHost string) (*policyService, error) {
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
	policies := &policyService{dir: dir, publicHost: publicHost, registry: filepath.Join(root, ".state", "users"), key: key, probeKey: probeKey, traffic: traffic, recovering: make(map[string]bool)}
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

func (p *policyService) serve(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := r.Header.Values("Authorization")
	if !exitID.MatchString(id) || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := fleet.Load(p.dir, id)
	presented := hashExitToken(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil || subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(presented)) != 1 {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	if err := p.cleanupPublishedReplacements(); err != nil {
		log.Printf("retire previous route generation: %v", err)
	}
	record, err = fleet.Load(p.dir, id)
	if err != nil {
		http.Error(w, "Node registration unavailable.", http.StatusServiceUnavailable)
		return
	}
	var linkConfig *nodepolicy.LinkConfig
	protocolChanged := false
	if record.Node != nil {
		key := r.Header.Get("X-OREM-Link-Key")
		if r.Header.Get("X-OREM-Node") != "1" || !wireguard.ValidKey(key) || record.Node.PublicKey != key {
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
				saveErr = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw)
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
			allowed := registration.Config{FirstPort: record.Node.FirstPort, LastPort: record.Node.LastPort}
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
			if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), data) != nil {
				http.Error(w, "Could not save the relay preparation result.", http.StatusServiceUnavailable)
				return
			}
		}
		if !record.IsExit() {
			p.publish(w, r, record, nodepolicy.Snapshot{Node: id, Relay: record.Relay, Links: linkConfig, Forwards: forwards}, 0, nil)
			return
		}
	}
	if protocolChanged && record.Relay == nil {
		raw, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw) != nil {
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

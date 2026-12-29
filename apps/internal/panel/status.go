package panel

import (
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type nodeStatus struct {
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

func (p *policyService) list(w http.ResponseWriter, _ *http.Request) {
	exits, err := p.statuses()
	if err != nil {
		http.Error(w, "Exit registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	exits = slices.DeleteFunc(exits, func(status nodeStatus) bool { return !status.Exit })
	writeJSON(w, http.StatusOK, exits)
}

func (p *policyService) statuses() ([]nodeStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statusesLocked()
}

func (p *policyService) statusesLocked() ([]nodeStatus, error) {
	files, err := os.ReadDir(p.dir)
	if err != nil {
		return nil, err
	}
	exits := []nodeStatus{}
	paths, err := routing.LoadPaths(p.dir)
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
		record, err := fleet.Load(p.dir, id)
		if err != nil {
			return nil, err
		}
		status := nodeStatus{ID: id, Exit: record.IsExit(), Applied: record.Applied, Published: record.Published, Online: p.online(id)}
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
			forwards, engines := routing.EffectivePolicy(paths, id, disabled)
			saved, err := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			status.ProtocolPending = !status.Online || err != nil || saved.Version != record.Applied || !slices.Equal(saved.Forwards, forwards) || !slices.Equal(saved.Engines, engines)
			status.ProtocolUpgrade = disabled != 0 && !record.ProtocolSwitches
			break
		}
		if status.Online && record.RelayVersion > 0 && record.Applied >= record.RelayVersion {
			status.RelayPort = record.RelayPort
		}
		exits = append(exits, status)
	}
	return exits, nil
}

func (p *policyService) online(id string) bool {
	return time.Since(p.seen[id]) <= nodeFreshness
}

func (p *policyService) status(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !exitID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := fleet.Load(p.dir, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Applied uint64 `json:"applied"`
	}{record.Applied})
}

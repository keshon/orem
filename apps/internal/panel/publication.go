package panel

import (
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func (p *policyService) publish(w http.ResponseWriter, r *http.Request, record fleet.Record, snapshot nodepolicy.Snapshot, port uint16, stage *stagedReconnect) {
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
		snapshot.Upgrade, upgradeErr = fleet.UpgradePolicy(p.dir, id, record, r.Header.Get("X-OREM-Upgrade-Status"))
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
		if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), data) != nil {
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

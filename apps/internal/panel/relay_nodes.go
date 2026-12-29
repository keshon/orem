package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func validRelayUpstream(upstream string) bool {
	host, port, err := net.SplitHostPort(upstream)
	if err != nil || len(upstream) > 259 {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number > 0 && (net.ParseIP(host) != nil || stackstate.ValidExitHost(host))
}

func (p *panel) registerRelay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var config nodepolicy.RelayConfig
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	err := decoder.Decode(&config)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !exitID.MatchString(id) || id == "local" ||
		config.Prepare != nil || len(config.ListenerPlans()) != 0 {
		http.Error(w, "Choose a valid node ID.", http.StatusBadRequest)
		return
	}
	if config.Address != "" {
		address, err := netip.ParseAddr(config.Address)
		if err != nil || !address.Is4() || !routeID.MatchString(id) || config.Route != "" || config.Upstream != "" {
			http.Error(w, "Enter the public IPv4 address for the managed relay.", http.StatusBadRequest)
			return
		}
		config.Route = id
	} else {
		if !routeID.MatchString(config.Route) || !validRelayUpstream(config.Upstream) {
			http.Error(w, "Choose a route and upstream address.", http.StatusBadRequest)
			return
		}
		topology, err := p.readTopology(r.Context())
		if err != nil {
			http.Error(w, "Could not read the configured routes.", http.StatusServiceUnavailable)
			return
		}
		if !slices.ContainsFunc(topology.Routes, func(route setupRoute) bool { return route.ID == config.Route && len(route.Hops) > 0 }) {
			http.Error(w, "Choose an existing relay route.", http.StatusConflict)
			return
		}
	}

	p.policies.mu.Lock()
	defer p.policies.mu.Unlock()
	_, err = os.Stat(fleet.RecordPath(p.policies.dir, id))
	if !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "This node ID is already registered or the registry is unavailable.", http.StatusConflict)
		return
	}
	nodes, err := p.policies.statusesLocked()
	if err != nil {
		http.Error(w, "Node registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	if slices.ContainsFunc(nodes, func(node nodeStatus) bool { return node.Relay != nil && node.Relay.Route == config.Route }) {
		http.Error(w, "This route or node ID already has a managed entry.", http.StatusConflict)
		return
	}
	p.policies.issueRegistration(w, id, fleet.Record{Relay: &config})
}

func (p *policyService) setRelayUpstream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var input struct {
		Expected string `json:"expected"`
		Upstream string `json:"upstream"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !exitID.MatchString(id) || !validRelayUpstream(input.Upstream) {
		http.Error(w, "Enter a valid relay upstream.", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := fleet.Load(p.dir, id)
	if err != nil || record.Relay == nil {
		http.NotFound(w, r)
		return
	}
	if record.Relay.Address != "" {
		http.Error(w, "This relay has no primary upstream to change.", http.StatusConflict)
		return
	}
	if record.Relay.Upstream != input.Expected && record.Relay.Upstream != input.Upstream {
		http.Error(w, "The relay configuration changed. Refresh Setup and retry.", http.StatusConflict)
		return
	}
	if record.Relay.Prepare != nil {
		http.Error(w, "The relay is preparing an identity. Wait for its acknowledgement.", http.StatusConflict)
		return
	}
	record.Relay.Upstream = input.Upstream
	data, err := json.Marshal(record)
	if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), data) != nil {
		http.Error(w, "Could not publish relay configuration.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *policyService) prepareRelay(ctx context.Context, route, gateway string, target relayExit) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	nodes, err := p.statusesLocked()
	if err != nil {
		return errors.New("node registry unavailable")
	}
	index := slices.IndexFunc(nodes, func(node nodeStatus) bool {
		return node.Relay != nil && node.Relay.Route == route
	})
	if index < 0 || !nodes[index].Online || nodes[index].Pending {
		return errors.New("the route needs an online managed entry with an acknowledged upstream")
	}
	id := nodes[index].ID
	record, err := fleet.Load(p.dir, id)
	if err != nil {
		return errors.New("could not load the managed relay")
	}
	if record.Relay.Prepare != nil {
		if record.Relay.Prepare.Gateway == gateway && record.Relay.Prepare.ServerName == target.host {
			return nil
		}
		return errors.New("the relay already has a pending identity preparation")
	}

	var invitation struct {
		Token string `json:"token"`
	}
	err = target.control(ctx, http.MethodPost, "invite", route, &invitation)
	if err != nil || !archiveDigest.MatchString(invitation.Token) {
		return errors.New("the target could not issue an invitation; use the inactive-key replacement flow for an existing key")
	}
	var generation [16]byte
	_, err = rand.Read(generation[:])
	if err != nil {
		return err
	}
	record.Relay.Prepare = &nodepolicy.RelayIdentityPlan{
		ID: hex.EncodeToString(generation[:]), URL: "https://" + target.host + "/relay-enroll",
		Token: invitation.Token, Gateway: gateway, ServerName: target.host,
	}
	record.PreparationExpires = time.Now().Add(10 * time.Minute)
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), data)
}

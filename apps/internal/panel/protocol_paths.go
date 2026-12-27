package panel

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func (p *exitPolicies) protocolPaths() (map[string]controller.ProtocolPath, error) {
	paths := make(map[string]controller.ProtocolPath)
	raw, err := os.ReadFile(filepath.Join(p.dir, "protocol-paths.json"))
	if errors.Is(err, os.ErrNotExist) {
		return paths, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &paths)
	if paths == nil {
		paths = make(map[string]controller.ProtocolPath)
	}
	if err != nil {
		return nil, err
	}
	for route, path := range paths {
		path.TCPUpstream = netip.AddrPort{}
		if len(path.Hops) > 0 && p.mtlsDownstreamReady(route, path.Nodes) && p.mtlsApplied(path.Nodes[0], route) {
			exit, loadErr := p.load(path.Exit)
			if loadErr != nil {
				return nil, loadErr
			}
			path.TCPUpstream = netip.AddrPortFrom(exit.Node.Address, exit.Node.GatewayPort)
			if len(path.Hops) > 1 {
				path.TCPUpstream = path.Hops[1]
			}
		}
		paths[route] = path
	}
	return paths, nil
}

func (p *exitPolicies) saveProtocolPaths(paths map[string]controller.ProtocolPath) error {
	raw, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(p.dir, "protocol-paths.json"), raw)
}

// reserveProtocols owns private engine ports and public relay listeners for this path.
// A retry reuses its keys and all previously reserved sockets.
func (p *exitPolicies) reserveProtocols(reservation controller.ProtocolReservation, prepare bool) (controller.ProtocolPath, error) {
	route, nodes, hops := reservation.ID, reservation.Nodes, reservation.Hops
	p.mu.Lock()
	defer p.mu.Unlock()
	paths, err := p.protocolPaths()
	if err != nil {
		return controller.ProtocolPath{}, err
	}
	if previous, ok := paths[route]; ok {
		if !slices.Equal(previous.Nodes, nodes) || !slices.Equal(previous.Hops, hops) || previous.Engine.CredentialRoute != reservation.StableID || previous.Replaces != reservation.Replaces {
			return controller.ProtocolPath{}, errors.New("protocol route already reserved for another path")
		}
		return previous, nil
	}
	if !prepare {
		return controller.ProtocolPath{}, errors.New("prepare protocol listeners first")
	}
	capabilities := make(map[string]controller.ProtocolNode)
	for _, id := range nodes {
		record, err := p.load(id)
		if err != nil || record.Node == nil || !record.Protocols {
			return controller.ProtocolPath{}, errors.New("upgrade all nodes to the protocol-capable agent")
		}
		node := record.Node
		ports, reported := p.portReports[id]
		if !reported || !p.online(id) {
			return controller.ProtocolPath{}, fmt.Errorf("node %s has no current occupied-port report; update its agent and wait for it to reconnect", id)
		}
		capability := controller.ProtocolNode{Address: node.Address, PrivateAddress: node.PrivateAddress, FirstPort: node.FirstPort, LastPort: node.LastPort, GatewayPort: node.GatewayPort, LinkPort: node.LinkPort, ExitHost: node.ExitHost}
		capability.OccupiedPorts = ports
		if record.Relay != nil {
			capability.Listeners = record.Relay.ListenerPlans()
		}
		capabilities[id] = capability
	}
	path, err := controller.PlanProtocols(reservation, capabilities, paths)
	if err != nil {
		return controller.ProtocolPath{}, err
	}
	paths[route] = path
	err = p.saveProtocolPaths(paths)
	if err != nil {
		return controller.ProtocolPath{}, err
	}
	paths, err = p.protocolPaths()
	return paths[route], err
}

func (p *exitPolicies) protocolPolicy(id string) ([]nodepolicy.Forward, []nodepolicy.Engine, error) {
	paths, err := p.protocolPaths()
	if err != nil {
		return nil, nil, err
	}
	disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
	if err != nil {
		return nil, nil, err
	}
	forwards, engines := effectiveProtocolPolicy(paths, id, disabled)
	record, err := p.load(id)
	if err != nil {
		return nil, nil, err
	}
	// Additional stream listeners use the Naive route's enrolled identity.
	// Do not publish them before that entry has been assigned its identity.
	forwards = slices.DeleteFunc(forwards, func(plan nodepolicy.Forward) bool {
		if plan.Service == 0 {
			return false
		}
		if record.Relay == nil {
			return true
		}
		return !slices.ContainsFunc(record.Relay.ListenerPlans(), func(listener nodepolicy.RelayListenerPlan) bool {
			return listener.Route == plan.Route && listener.ForwardTo == "" && listener.Identity.ID != ""
		})
	})
	return forwards, engines, nil
}

func effectiveProtocolPolicy(paths map[string]controller.ProtocolPath, id string, disabled stackstate.DisabledProtocols) ([]nodepolicy.Forward, []nodepolicy.Engine) {
	var ids []string
	for route := range paths {
		ids = append(ids, route)
	}
	slices.Sort(ids)
	var forwards []nodepolicy.Forward
	var engines []nodepolicy.Engine
	for _, route := range ids {
		path := paths[route]
		forwards = append(forwards, path.ActiveForwards(id, disabled)...)
		if path.Exit == id {
			engine := path.ActiveEngine(disabled)
			if engine.Enabled() {
				engines = append(engines, engine)
			}
		}
	}
	return forwards, engines
}

func (p *exitPolicies) waitProtocols(ctx context.Context, path controller.ProtocolPath) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pending := ""
		p.mu.Lock()
		paths, err := p.protocolPaths()
		if err != nil {
			p.mu.Unlock()
			return err
		}
		current, exists := paths[path.Route]
		if !exists {
			p.mu.Unlock()
			return errors.New("protocol reservation was removed")
		}
		path = current
		disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
		if err != nil {
			p.mu.Unlock()
			return err
		}
		for index, id := range path.Nodes {
			record, err := p.load(id)
			saved, readErr := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			engine := path.ActiveEngine(disabled)
			wantEngine := id == path.Exit && engine.Enabled()
			installedEngine := slices.IndexFunc(saved.Engines, func(plan nodepolicy.Engine) bool { return plan.Route == path.Route })
			if err != nil || readErr != nil || record.Applied != saved.Version || !p.online(id) ||
				id == path.Exit && (wantEngine && !slices.Contains(saved.Engines, engine) || !wantEngine && installedEngine >= 0) ||
				id != path.Exit && !matchesRouteForwards(saved.Forwards, path.ActiveForwards(id, disabled), path.Route) {
				pending = id
				break
			}
			if id != path.Exit {
				if record.Relay == nil {
					pending = id
					break
				}
				listener, _ := record.listenerAt(path.Hops[index].Port())
				if listener == nil || listener.Route != path.Route || !listenerApplied(record, listener) {
					pending = id
					break
				}
			}
		}
		p.mu.Unlock()
		if pending == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("node %s has not applied the protocol listeners", pending)
		case <-ticker.C:
		}
	}
}

func matchesRouteForwards(have, want []nodepolicy.Forward, route string) bool {
	actual := make([]nodepolicy.Forward, 0, len(want))
	for _, forward := range have {
		if forward.Route == route {
			actual = append(actual, forward)
		}
	}
	return slices.Equal(actual, want)
}

func (p *exitPolicies) removeProtocols(route string) error {
	paths, err := p.protocolPaths()
	if err != nil {
		return err
	}
	if _, ok := paths[route]; !ok {
		return nil
	}
	delete(paths, route)
	return p.saveProtocolPaths(paths)
}

func (p *exitPolicies) protocolPortReserved(node string, port uint16, route string) bool {
	paths, err := p.protocolPaths()
	if err != nil {
		return true
	}
	for _, path := range paths {
		if path.Route != route {
			for i, hop := range path.Hops {
				if i >= len(path.Nodes) {
					return true
				}
				if path.Nodes[i] == node && hop.Port() == port {
					return true
				}
			}
		}
		for _, plan := range path.Forwards[node] {
			if plan.Bind.Port() == port {
				return true
			}
		}
	}
	return false
}

func protocolArgs(p stackstate.ProtocolProfiles) []string {
	return []string{strconv.Itoa(int(p.RealityPort)), strconv.Itoa(int(p.TrojanPort)), strconv.Itoa(int(p.HysteriaPort)), p.RealityPublic, p.ShortID}
}

// cleanupPublishedReplacements uses the catalog as the commit record, so a
// controller restart after publication also retires the superseded generation.
// The policy lock must be held by the caller.
func (p *exitPolicies) cleanupPublishedReplacements() error {
	paths, err := p.protocolPaths()
	if err != nil {
		return err
	}
	var pending []controller.ProtocolPath
	for _, path := range paths {
		if path.Replaces != "" {
			pending = append(pending, path)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	routes, err := controller.ReadExitRoutes(p.registry)
	if err != nil {
		return err
	}
	for _, path := range pending {
		if routes[path.Exit].LogicalIDs[path.Route] != path.Engine.CredentialRoute {
			continue
		}
		if old, exists := paths[path.Replaces]; exists {
			err = p.retireProtocolPath(old)
			if err != nil {
				return err
			}
		}
		paths, err = p.protocolPaths()
		if err != nil {
			return err
		}
		path.Replaces = ""
		paths[path.Route] = path
		err = p.saveProtocolPaths(paths)
		if err != nil {
			return err
		}
	}
	return nil
}

// Retire the desired resources before requesting removal of the remote issuer key.
// A retry after a partial write can safely use the same path reservation.
func (p *exitPolicies) retireProtocolPath(path controller.ProtocolPath) error {
	if len(path.Hops) > 0 {
		err := p.recordRetirement(path.Route, path.Exit)
		if err != nil {
			return err
		}
	}
	for _, id := range path.Nodes {
		record, err := p.load(id)
		if err != nil {
			return err
		}
		if record.Relay == nil {
			continue
		}
		changed := false
		for _, listener := range record.Relay.ListenerPlans() {
			if listener.Route == path.Route {
				record.clearListener(listener.Port)
				changed = true
			}
		}
		if !changed {
			continue
		}
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		err = nodepolicy.WritePrivate(p.registration(id), raw)
		if err != nil {
			return err
		}
	}
	return p.removeLinks(path.Route)
}

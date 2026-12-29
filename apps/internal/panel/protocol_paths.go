package panel

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func (p *policyService) reserveProtocols(reservation routing.HysteriaReservation, prepare bool) (routing.HysteriaPath, error) {
	route, nodes, hops := reservation.ID, reservation.Nodes, reservation.Hops
	p.mu.Lock()
	defer p.mu.Unlock()
	paths, err := routing.LoadPaths(p.dir)
	if err != nil {
		return routing.HysteriaPath{}, err
	}
	if previous, ok := paths[route]; ok {
		if !slices.Equal(previous.Nodes, nodes) || !slices.Equal(previous.Hops, hops) || previous.Engine.CredentialRoute != reservation.StableID || previous.Replaces != reservation.Replaces {
			return routing.HysteriaPath{}, errors.New("protocol route already reserved for another path")
		}
		return previous, nil
	}
	if !prepare {
		return routing.HysteriaPath{}, errors.New("prepare protocol listeners first")
	}
	capabilities := make(map[string]routing.HysteriaNode)
	for _, id := range nodes {
		record, err := fleet.Load(p.dir, id)
		if err != nil || record.Node == nil || !record.Protocols {
			return routing.HysteriaPath{}, errors.New("upgrade all nodes to the protocol-capable agent")
		}
		node := record.Node
		ports, reported := p.portReports[id]
		if !reported || !p.online(id) {
			return routing.HysteriaPath{}, fmt.Errorf("node %s has no current occupied-port report; update its agent and wait for it to reconnect", id)
		}
		capability := routing.HysteriaNode{Address: node.Address, PrivateAddress: node.PrivateAddress, FirstPort: node.FirstPort, LastPort: node.LastPort, GatewayPort: node.GatewayPort, LinkPort: node.LinkPort, ExitHost: node.ExitHost}
		capability.OccupiedPorts = ports
		if record.Relay != nil {
			capability.Listeners = record.Relay.ListenerPlans()
		}
		capabilities[id] = capability
	}
	path, err := routing.PlanHysteria(reservation, capabilities, paths)
	if err != nil {
		return routing.HysteriaPath{}, err
	}
	paths[route] = path
	err = routing.SavePaths(p.dir, paths)
	if err != nil {
		return routing.HysteriaPath{}, err
	}
	paths, err = routing.LoadPaths(p.dir)
	return paths[route], err
}

func (p *policyService) protocolPolicy(id string) ([]nodepolicy.Forward, []nodepolicy.Engine, error) {
	paths, err := routing.LoadPaths(p.dir)
	if err != nil {
		return nil, nil, err
	}
	disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
	if err != nil {
		return nil, nil, err
	}
	forwards, engines := routing.EffectivePolicy(paths, id, disabled)
	record, err := fleet.Load(p.dir, id)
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

func (p *policyService) waitProtocols(ctx context.Context, path routing.HysteriaPath) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pending := ""
		p.mu.Lock()
		paths, err := routing.LoadPaths(p.dir)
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
			record, err := fleet.Load(p.dir, id)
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
				listener, _ := record.ListenerAt(path.Hops[index].Port())
				if listener == nil || listener.Route != path.Route || !fleet.ListenerApplied(record, listener) {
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

func (p *policyService) removeProtocols(route string) error {
	paths, err := routing.LoadPaths(p.dir)
	if err != nil {
		return err
	}
	if _, ok := paths[route]; !ok {
		return nil
	}
	delete(paths, route)
	return routing.SavePaths(p.dir, paths)
}

func (p *policyService) protocolPortReserved(node string, port uint16, route string) bool {
	paths, err := routing.LoadPaths(p.dir)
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

func protocolArgs(p stackstate.HysteriaConfig) []string {
	return []string{p.String()}
}

// cleanupPublishedReplacements uses the catalog as the commit record, so a
// controller restart after publication also retires the superseded generation.
// The policy lock must be held by the caller.
func (p *policyService) cleanupPublishedReplacements() error {
	paths, err := routing.LoadPaths(p.dir)
	if err != nil {
		return err
	}
	var pending []routing.HysteriaPath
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
			err = p.retireHysteriaPath(old)
			if err != nil {
				return err
			}
		}
		paths, err = routing.LoadPaths(p.dir)
		if err != nil {
			return err
		}
		path.Replaces = ""
		paths[path.Route] = path
		err = routing.SavePaths(p.dir, paths)
		if err != nil {
			return err
		}
	}
	return nil
}

// Retire the desired resources before requesting removal of the remote issuer key.
// A retry after a partial write can safely use the same path reservation.
func (p *policyService) retireHysteriaPath(path routing.HysteriaPath) error {
	if len(path.Hops) > 0 {
		err := p.recordRetirement(path.Route, path.Exit)
		if err != nil {
			return err
		}
	}
	for _, id := range path.Nodes {
		record, err := fleet.Load(p.dir, id)
		if err != nil {
			return err
		}
		if record.Relay == nil {
			continue
		}
		changed := false
		for _, listener := range record.Relay.ListenerPlans() {
			if listener.Route == path.Route {
				record.ClearListener(listener.Port)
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
		err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw)
		if err != nil {
			return err
		}
	}
	return p.removeLinks(path.Route)
}

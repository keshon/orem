package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type listenerDraft struct {
	ID           string            `json:"id"`
	ExitID       string            `json:"exitId"`
	Hop          string            `json:"hop"`
	Transit      *listenerTransit  `json:"transit,omitempty"`
	Transits     []listenerTransit `json:"transits,omitempty"`
	AllProtocols bool              `json:"allProtocols,omitempty"`
	Replace      string            `json:"replace,omitempty"`
	Revision     string            `json:"revision,omitempty"`
}

type listenerTransit struct {
	Node string `json:"node"`
	Hop  string `json:"hop"`
}

type routePlan struct {
	draft                  listenerDraft
	target                 relayExit
	endpoint               netip.AddrPort
	hops                   []routing.Transit
	path                   []string
	private                bool
	entryTarget            string
	protocols              routing.HysteriaPath
	previous, previousExit string
}

func advertisesPort(ports string, port uint16) bool {
	return slices.Contains(strings.Split(ports, ","), strconv.Itoa(int(port)))
}

func (p *panel) manageListener(w http.ResponseWriter, r *http.Request) {
	action, node := r.PathValue("action"), r.PathValue("id")
	if p.enrollment == nil || !exitID.MatchString(node) || (action != "prepare" && action != "publish" && action != "discard") {
		http.NotFound(w, r)
		return
	}
	var draft listenerDraft
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	err := decoder.Decode(&draft)
	endpoint, parseErr := netip.ParseAddrPort(draft.Hop)
	if err != nil || decoder.Decode(new(any)) != io.EOF || parseErr != nil || !endpoint.Addr().Is4() ||
		endpoint.Port() < 1024 || !routeID.MatchString(draft.ID) || draft.ID == "direct" || draft.ID == "relay" {
		http.Error(w, "Choose a relay port and registered exit.", http.StatusBadRequest)
		return
	}
	timeout := 45 * time.Second
	if action == "prepare" {
		timeout += 45 * time.Second
	}
	if action == "prepare" && len(draft.Transits) > 1 {
		timeout += time.Duration(min(len(draft.Transits), 7)-1) * 32 * time.Second
	}
	if draft.AllProtocols {
		timeout += 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	topology, err := p.readTopology(ctx)
	if err != nil {
		http.Error(w, "Could not read the configured routes.", http.StatusServiceUnavailable)
		return
	}
	var previous, previousExit string
	if draft.Replace != "" {
		index := slices.IndexFunc(topology.Routes, func(route setupRoute) bool { return route.ID == draft.Replace })
		if index < 0 || !draft.AllProtocols || len(topology.Routes[index].Hops) == 0 {
			http.Error(w, "Choose an existing relay route.", http.StatusConflict)
			return
		}
		existing := topology.Routes[index]
		if action == "publish" && existing.Generation == draft.ID {
			p.policies.mu.Lock()
			err = p.policies.cleanupPublishedReplacements()
			p.policies.mu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if action != "discard" && topology.Revision != draft.Revision {
			http.Error(w, "Setup changed. Review the replacement path again.", http.StatusConflict)
			return
		}
		previousExit = existing.ExitID
		previous = existing.Generation
		if previous == "" {
			previous = existing.ID
		}
		if draft.ID == previous || draft.ID == draft.Replace {
			http.Error(w, "Prepare a separate listener generation.", http.StatusConflict)
			return
		}
	}
	record, err := p.listenerNode(node, endpoint, draft, topology)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	transits := draft.Transits
	if draft.Transit != nil {
		if len(transits) > 0 {
			http.Error(w, "Use one transit list.", http.StatusBadRequest)
			return
		}
		transits = []listenerTransit{*draft.Transit}
	}
	if len(transits) > 7 {
		http.Error(w, "A route can use up to eight relays.", http.StatusBadRequest)
		return
	}
	hops := make([]routing.Transit, 0, len(transits))
	seenNodes := map[string]bool{node: true}
	seenAddresses := map[netip.Addr]bool{endpoint.Addr(): true}
	for _, transit := range transits {
		address, err := netip.ParseAddrPort(transit.Hop)
		if err != nil || !address.Addr().Is4() || address.Port() < 1024 ||
			!exitID.MatchString(transit.Node) || seenNodes[transit.Node] || seenAddresses[address.Addr()] {
			http.Error(w, "Choose a different managed relay for each hop.", http.StatusBadRequest)
			return
		}
		seenNodes[transit.Node] = true
		seenAddresses[address.Addr()] = true
		transitDraft := draft
		transitDraft.Hop = transit.Hop
		transitRecord, err := p.listenerNode(transit.Node, address, transitDraft, topology)
		if err != nil || transitRecord.Relay.Address == "" {
			http.Error(w, "Transit relay "+transit.Node+" is offline or does not advertise this port.", http.StatusConflict)
			return
		}
		hops = append(hops, routing.Transit{Node: transit.Node, Endpoint: address, Record: transitRecord})
	}
	if action == "discard" {
		p.discardRoute(w, node, endpoint.Port(), draft, hops)
		return
	}
	target, err := p.managedListenerExit(draft.ExitID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	path := []string{node}
	for _, hop := range hops {
		path = append(path, hop.Node)
	}
	path = append(path, draft.ExitID)
	private, err := p.policies.privatePath(draft.ID, path, action == "prepare")
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	var protocols routing.HysteriaPath
	if !draft.AllProtocols {
		p.policies.mu.Lock()
		paths, readErr := routing.LoadPaths(p.policies.dir)
		p.policies.mu.Unlock()
		if readErr != nil {
			http.Error(w, "Protocol reservation unavailable.", http.StatusServiceUnavailable)
			return
		}
		if _, exists := paths[draft.ID]; exists {
			http.Error(w, "This route already reserves a Hysteria 2 port. Retry with the same selection or discard it.", http.StatusConflict)
			return
		}
	}
	if draft.AllProtocols {
		if private == nil || target.local != nil {
			http.Error(w, "All protocols require native managed relays and exit.", http.StatusConflict)
			return
		}
		endpoints := []netip.AddrPort{endpoint}
		for _, hop := range hops {
			endpoints = append(endpoints, hop.Endpoint)
		}
		protocols, err = p.policies.reserveProtocols(routing.HysteriaReservation{ID: draft.ID, StableID: draft.Replace, Replaces: previous, Nodes: path, Hops: endpoints}, action == "prepare")
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	streams := p.policies.supportsMTLS(path)
	gateway := target.gateway()
	if streams {
		exit, loadErr := fleet.Load(p.policies.dir, draft.ExitID)
		if loadErr != nil {
			http.Error(w, "Exit unavailable.", http.StatusConflict)
			return
		}
		gateway = netip.AddrPortFrom(exit.Node.Address, target.port).String()
	}
	if private != nil && !streams {
		gateway = netip.AddrPortFrom(private[draft.ExitID], target.port).String()
	}
	var privateTargets map[string]netip.Addr
	if !streams {
		privateTargets = private
	}
	entryTarget := routing.PlanTransits(hops, gateway, privateTargets)
	plan := routePlan{
		draft: draft, target: target, endpoint: endpoint, hops: hops, path: path,
		private: private != nil, entryTarget: entryTarget, protocols: protocols,
		previous: previous, previousExit: previousExit,
	}
	if action == "prepare" {
		p.prepareRoute(ctx, w, plan)
		return
	}
	listener, listenerExit := record.ListenerAt(endpoint.Port())
	if listener == nil || listener.Route != draft.ID || listener.Port != endpoint.Port() ||
		listenerExit != draft.ExitID || listener.Identity.ServerName != target.gatewayName() ||
		listener.Identity.Gateway != entryTarget {
		http.Error(w, "Prepare this entry on the relay first.", http.StatusConflict)
		return
	}

	for i := len(hops) - 1; i >= 0; i-- {
		hop := hops[i]
		if !hop.Applied(draft.ID, draft.ExitID) {
			http.Error(w, "Transit relay "+hop.Node+" has not acknowledged this path.", http.StatusConflict)
			return
		}
	}
	if !fleet.ListenerApplied(record, listener) {
		http.Error(w, "The entry relay has not acknowledged the new port yet. Check the downstream relay and retry.", http.StatusConflict)
		return
	}
	if err := p.verifyManagedEntry(ctx, target, draft.ID, draft.Hop, false); err != nil {
		http.Error(w, "The public entry is not ready yet. "+err.Error(), http.StatusConflict)
		return
	}
	p.publishRoute(ctx, w, plan)
}

func (p *panel) listenerNode(node string, endpoint netip.AddrPort, draft listenerDraft, topology stackTopology) (fleet.Record, error) {
	p.policies.mu.Lock()
	record, err := fleet.Load(p.policies.dir, node)
	online := p.policies.online(node)
	reserved := p.policies.protocolPortReserved(node, endpoint.Port(), draft.ID)
	p.policies.mu.Unlock()
	if err != nil || reserved || !online || record.Relay == nil || !advertisesPort(record.ListenerPorts, endpoint.Port()) {
		return fleet.Record{}, errors.New("the selected relay has not enabled this port")
	}
	matches := record.Relay.Address == endpoint.Addr().String()
	for _, route := range topology.Routes {
		if route.ID == draft.ID || route.Generation == draft.ID || slices.Contains(route.Hops, draft.Hop) {
			return fleet.Record{}, errors.New("this route ID or public entry is already in use")
		}
		if record.Relay.Address == "" && route.ID == record.Relay.Route && len(route.Hops) > 0 {
			entry, err := netip.ParseAddrPort(route.Hops[0])
			matches = err == nil && entry.Addr() == endpoint.Addr()
		}
	}
	if !matches {
		return fleet.Record{}, errors.New("the public entry address does not belong to this relay")
	}
	return record, nil
}

func (p *policyService) hasManagedListener(route string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	owner, err := p.listenerOwnerLocked(route)
	return owner != "", err
}

func (p *policyService) listenerOwnerLocked(route string) (string, error) {
	nodes, err := p.statusesLocked()
	if err != nil {
		return "", err
	}
	for _, node := range nodes {
		if node.Relay == nil {
			continue
		}
		record, err := fleet.Load(p.dir, node.ID)
		if err != nil {
			return "", err
		}
		for _, listener := range record.Relay.ListenerPlans() {
			if listener.Route == route && listener.ForwardTo == "" {
				return node.ID, nil
			}
		}
	}
	return "", nil
}

func (p *policyService) discardListener(node string, port uint16, draft listenerDraft) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.staged != nil && slices.Contains(p.staged.routes, draft.ID) {
		return errors.New("wait for the current route checks to finish")
	}
	routes, err := controller.ReadExitRoutes(p.registry)
	if err != nil {
		return errors.New("could not read published routes")
	}
	for _, route := range routes {
		if slices.Contains(route.Relays, draft.ID) {
			return errors.New("this entry already serves a published route")
		}
	}
	record, err := fleet.Load(p.dir, node)
	if err != nil || record.Relay == nil {
		return errors.New("there is no prepared entry on this relay")
	}
	listener, listenerExit := record.ListenerAt(port)
	if listener == nil {
		return nil
	}
	if listener.Route != draft.ID || listenerExit != draft.ExitID {
		return errors.New("the prepared entry has changed")
	}
	record.ClearListener(port)
	data, err := json.Marshal(record)
	if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, node), data) != nil {
		return errors.New("could not discard the prepared entry")
	}
	return nil
}

// releaseRouteListeners runs under the policy lock after the route is removed.
func (p *panel) releaseRouteListeners(ctx context.Context, node, route string) error {
	record, err := fleet.Load(p.policies.dir, node)
	if err != nil {
		return err
	}
	plans := record.Relay.ListenerPlans()
	index := slices.IndexFunc(plans, func(plan nodepolicy.RelayListenerPlan) bool {
		return plan.Route == route
	})
	if index < 0 {
		return nil
	}
	plan := plans[index]
	_, exitID := record.ListenerAt(plan.Port)
	if plan.ForwardTo == "" {
		if err := p.retireListenerIdentity(ctx, exitID, route); err != nil {
			return err
		}
	}
	record.ClearListener(plan.Port)
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(fleet.RecordPath(p.policies.dir, node), data)
}

func (p *panel) discardRoute(w http.ResponseWriter, node string, port uint16, draft listenerDraft, hops []routing.Transit) {
	if err := p.policies.discardListener(node, port, draft); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	for _, hop := range hops {
		if err := p.policies.discardListener(hop.Node, hop.Endpoint.Port(), draft); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	p.policies.mu.Lock()
	paths, err := routing.LoadPaths(p.policies.dir)
	if err == nil {
		if path, exists := paths[draft.ID]; exists {
			err = p.policies.retireHysteriaPath(path)
		} else {
			err = p.policies.removeLinks(draft.ID)
		}
	}
	p.policies.mu.Unlock()
	if err != nil {
		http.Error(w, "Could not release private link reservation.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
	return
}

func (p *panel) prepareRoute(ctx context.Context, w http.ResponseWriter, plan routePlan) {
	draft, path, hops := plan.draft, plan.path, plan.hops

	if plan.private {
		err := p.policies.waitNodePlans(ctx, path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}

	for i := len(hops) - 1; i >= 0; i-- {
		hop := hops[i]
		err := p.policies.queueTransit(ctx, hop.Node, hop.Endpoint.Port(), draft, hop.Target, hop.Bind)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	if plan.private {
		err := p.policies.waitNodePlans(ctx, path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	if err := p.policies.queueListener(ctx, path[0], plan.endpoint.Port(), draft, plan.target, plan.entryTarget); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if draft.AllProtocols {
		if err := p.policies.waitProtocols(ctx, plan.protocols); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	"github.com/keshon/orem/apps/internal/enrollment"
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
			p.exits.mu.Lock()
			err = p.exits.cleanupPublishedReplacements()
			p.exits.mu.Unlock()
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
	type transitHop struct {
		node     string
		endpoint netip.AddrPort
		record   registeredExit
	}
	hops := make([]transitHop, 0, len(transits))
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
		hops = append(hops, transitHop{node: transit.Node, endpoint: address, record: transitRecord})
	}
	if action == "discard" {
		if err := p.exits.discardListener(node, endpoint.Port(), draft); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		for _, hop := range hops {
			if err := p.exits.discardListener(hop.node, hop.endpoint.Port(), draft); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		p.exits.mu.Lock()
		paths, err := p.exits.protocolPaths()
		if err == nil {
			if path, exists := paths[draft.ID]; exists {
				err = p.exits.retireProtocolPath(path)
			} else {
				err = p.exits.removeLinks(draft.ID)
			}
		}
		p.exits.mu.Unlock()
		if err != nil {
			http.Error(w, "Could not release private link reservation.", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	target, err := p.managedListenerExit(draft.ExitID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	path := []string{node}
	for _, hop := range hops {
		path = append(path, hop.node)
	}
	path = append(path, draft.ExitID)
	private, err := p.exits.privatePath(draft.ID, path, action == "prepare")
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	var protocols controller.ProtocolPath
	if !draft.AllProtocols {
		p.exits.mu.Lock()
		paths, readErr := p.exits.protocolPaths()
		p.exits.mu.Unlock()
		if readErr != nil {
			http.Error(w, "Protocol reservation unavailable.", http.StatusServiceUnavailable)
			return
		}
		if _, exists := paths[draft.ID]; exists {
			http.Error(w, "This route already reserves all four protocols. Retry with the same selection or discard it.", http.StatusConflict)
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
			endpoints = append(endpoints, hop.endpoint)
		}
		protocols, err = p.exits.reserveProtocols(controller.ProtocolReservation{ID: draft.ID, StableID: draft.Replace, Replaces: previous, Nodes: path, Hops: endpoints}, action == "prepare")
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	streams := p.exits.supportsMTLS(path)
	gateway := target.gateway()
	if streams {
		exit, loadErr := p.exits.load(draft.ExitID)
		if loadErr != nil {
			http.Error(w, "Exit unavailable.", http.StatusConflict)
			return
		}
		gateway = netip.AddrPortFrom(exit.Node.Address, target.port).String()
	}
	if private != nil && !streams {
		gateway = netip.AddrPortFrom(private[draft.ExitID], target.port).String()
	}
	nextHop := func(hop transitHop) string {
		if private != nil && !streams {
			return netip.AddrPortFrom(private[hop.node], hop.endpoint.Port()).String()
		}
		return hop.endpoint.String()
	}
	bindHop := func(hop transitHop) string {
		if private != nil && !streams {
			return private[hop.node].String()
		}
		return ""
	}
	entryTarget := gateway
	if len(hops) > 0 {
		entryTarget = nextHop(hops[0])
	}
	if private != nil && action == "prepare" {
		err = p.exits.waitNodePlans(ctx, path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	if action == "prepare" {
		downstream := gateway
		for i := len(hops) - 1; i >= 0; i-- {
			hop := hops[i]
			err := p.exits.queueTransit(ctx, hop.node, hop.endpoint.Port(), draft, downstream, bindHop(hop))
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			downstream = nextHop(hop)
		}
		if private != nil {
			err = p.exits.waitNodePlans(ctx, path)
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		if err := p.exits.queueListener(ctx, node, endpoint.Port(), draft, target, entryTarget); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if draft.AllProtocols {
			if err := p.exits.waitProtocols(ctx, protocols); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	listener, listenerExit := record.listenerAt(endpoint.Port())
	if listener == nil || listener.Route != draft.ID || listener.Port != endpoint.Port() ||
		listenerExit != draft.ExitID || listener.Identity.ServerName != target.gatewayName() ||
		listener.Identity.Gateway != entryTarget {
		http.Error(w, "Prepare this entry on the relay first.", http.StatusConflict)
		return
	}
	downstream := gateway
	for i := len(hops) - 1; i >= 0; i-- {
		hop := hops[i]
		transit, transitExit := hop.record.listenerAt(hop.endpoint.Port())
		if transit == nil || transit.Route != draft.ID || transit.Port != hop.endpoint.Port() ||
			transitExit != draft.ExitID || transit.ForwardTo != downstream || transit.Bind != bindHop(hop) || !listenerApplied(hop.record, transit) {
			http.Error(w, "Transit relay "+hop.node+" has not acknowledged this path.", http.StatusConflict)
			return
		}
		downstream = nextHop(hop)
	}
	if !listenerApplied(record, listener) {
		http.Error(w, "The entry relay has not acknowledged the new port yet. Check the downstream relay and retry.", http.StatusConflict)
		return
	}
	if err := p.verifyManagedEntry(ctx, target, draft.ID, draft.Hop, false); err != nil {
		http.Error(w, "The public entry is not ready yet. "+err.Error(), http.StatusConflict)
		return
	}
	probe, err := newRouteProbe(draft.ID)
	if err != nil {
		http.Error(w, "Could not create a temporary route probe.", http.StatusServiceUnavailable)
		return
	}
	stage := &stagedReconnect{
		exitID: draft.ExitID, routes: []string{draft.ID},
		grants: map[string]string{draft.ID: ""}, probeRegistry: probe.registry,
	}
	if draft.Replace != "" {
		routes, err := controller.ReadExitRoutes(p.exits.registry)
		if err != nil {
			http.Error(w, "Could not read the previous route grants.", http.StatusServiceUnavailable)
			return
		}
		route := routes[previousExit]
		if !slices.Contains(route.Relays, previous) {
			http.Error(w, "The previous route changed. Review Setup again.", http.StatusConflict)
			return
		}
		stage.grants[draft.ID] = route.RelayMembers[previous]
		stage.logicalIDs = map[string]string{draft.ID: draft.Replace}
	}
	var release func()
	if target.local != nil {
		release, err = p.stageLocalRouteProbe(draft.ID, probe)
	} else {
		release, err = p.exits.stagePolicy(ctx, stage)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer release()
	if err := p.verifyManagedEntry(ctx, target, draft.ID, draft.Hop, target.local == nil); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err := p.enrollment.verifyRouteTraffic(ctx, target.host, endpoint, probe); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if draft.AllProtocols {
		credentialRoute := draft.ID
		if draft.Replace != "" {
			credentialRoute = draft.Replace
		}
		if err := p.verifyProtocolTraffic(ctx, target.host, endpoint.Addr(), protocols.Public, credentialRoute, probe); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	args := []string{"route", "create", draft.ID}
	if target.local == nil {
		args = []string{"route", "create-to", draft.ID, draft.ExitID}
	}
	if draft.AllProtocols {
		args = []string{"route", "create-to-protocols", draft.ID, draft.ExitID}
		args = append(args, protocolArgs(protocols.Public)...)
	}
	if draft.Replace != "" {
		args = []string{"route", "replace-protocols", draft.Replace, draft.ExitID, draft.ID, draft.Revision}
		args = append(args, protocolArgs(protocols.Public)...)
	}
	args = append(args, draft.Hop)
	for _, hop := range hops {
		args = append(args, hop.endpoint.String())
	}
	if draft.Replace != "" {
		cutover, stop := context.WithTimeout(context.Background(), commandTimeout)
		defer stop()
		_, err = p.routeCommand(cutover, args...)
		if err != nil {
			writeRouteFailure(w, err)
			return
		}
		p.exits.mu.Lock()
		err = p.exits.cleanupPublishedReplacements()
		p.exits.mu.Unlock()
		if err != nil {
			http.Error(w, "Route published. Retry to finish retiring its previous listeners.", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	p.writeRoute(w, args)
}

func (r registeredExit) listenerAt(port uint16) (*nodepolicy.RelayListenerPlan, string) {
	if primary := r.Relay.Listener; primary != nil && primary.Port == port {
		return primary, r.ListenerExit
	}
	for i := range r.Relay.Listeners {
		if r.Relay.Listeners[i].Port == port {
			return &r.Relay.Listeners[i], r.ListenerExits[port]
		}
	}
	return nil, ""
}

func (r registeredExit) listenerAvailable(route string) bool {
	plans := r.Relay.ListenerPlans()
	if !r.MultiListener && len(plans) > 0 {
		return false
	}
	return !slices.ContainsFunc(plans, func(plan nodepolicy.RelayListenerPlan) bool {
		return plan.Route == route
	})
}

func (r *registeredExit) addListener(plan nodepolicy.RelayListenerPlan, exitID string) {
	if !r.MultiListener {
		r.Relay.Listener, r.ListenerExit = &plan, exitID
		return
	}
	if r.ListenerExits == nil {
		r.ListenerExits = make(map[uint16]string)
	}
	r.ListenerExits[plan.Port] = exitID
	r.Relay.Listeners = append(r.Relay.Listeners, plan)
}

func (r *registeredExit) clearListener(port uint16) {
	if listener, _ := r.listenerAt(port); listener != nil {
		delete(r.MTLSGenerations, listener.Route)
	}
	if primary := r.Relay.Listener; primary != nil && primary.Port == port {
		r.Relay.Listener, r.ListenerExit = nil, ""
		return
	}
	r.Relay.Listeners = slices.DeleteFunc(r.Relay.Listeners, func(plan nodepolicy.RelayListenerPlan) bool {
		return plan.Port == port
	})
	delete(r.ListenerExits, port)
}

func listenerApplied(record registeredExit, listener *nodepolicy.RelayListenerPlan) bool {
	if listener == nil || record.Published == 0 || record.Applied != record.Published {
		return false
	}
	if primary := record.Relay.Listener; primary != nil && primary.Port == listener.Port {
		return record.PublishedListener == listener.Identity.ID
	}
	return record.PublishedListeners[listener.Port] == listener.Identity.ID
}

func (p *panel) listenerNode(node string, endpoint netip.AddrPort, draft listenerDraft, topology stackTopology) (registeredExit, error) {
	p.exits.mu.Lock()
	record, err := p.exits.load(node)
	online := p.exits.online(node)
	reserved := p.exits.protocolPortReserved(node, endpoint.Port(), draft.ID)
	p.exits.mu.Unlock()
	if err != nil || reserved || !online || record.Relay == nil || !advertisesPort(record.ListenerPorts, endpoint.Port()) {
		return registeredExit{}, errors.New("the selected relay has not enabled this port")
	}
	matches := record.Relay.Address == endpoint.Addr().String()
	for _, route := range topology.Routes {
		if route.ID == draft.ID || route.Generation == draft.ID || slices.Contains(route.Hops, draft.Hop) {
			return registeredExit{}, errors.New("this route ID or public entry is already in use")
		}
		if record.Relay.Address == "" && route.ID == record.Relay.Route && len(route.Hops) > 0 {
			entry, err := netip.ParseAddrPort(route.Hops[0])
			matches = err == nil && entry.Addr() == endpoint.Addr()
		}
	}
	if !matches {
		return registeredExit{}, errors.New("the public entry address does not belong to this relay")
	}
	return record, nil
}

func (p *exitPolicies) hasManagedListener(route string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	owner, err := p.listenerOwnerLocked(route)
	return owner != "", err
}

func (p *exitPolicies) listenerOwnerLocked(route string) (string, error) {
	nodes, err := p.statusesLocked()
	if err != nil {
		return "", err
	}
	for _, node := range nodes {
		if node.Relay == nil {
			continue
		}
		record, err := p.load(node.ID)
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

func (p *exitPolicies) discardListener(node string, port uint16, draft listenerDraft) error {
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
	record, err := p.load(node)
	if err != nil || record.Relay == nil {
		return errors.New("there is no prepared entry on this relay")
	}
	listener, listenerExit := record.listenerAt(port)
	if listener == nil {
		return nil
	}
	if listener.Route != draft.ID || listenerExit != draft.ExitID {
		return errors.New("the prepared entry has changed")
	}
	record.clearListener(port)
	data, err := json.Marshal(record)
	if err != nil || nodepolicy.WritePrivate(p.registration(node), data) != nil {
		return errors.New("could not discard the prepared entry")
	}
	return nil
}

// releaseRouteListeners runs under the policy lock after the route is removed.
func (p *panel) releaseRouteListeners(ctx context.Context, node, route string) error {
	record, err := p.exits.load(node)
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
	_, exitID := record.listenerAt(plan.Port)
	if plan.ForwardTo == "" {
		if err := p.retireListenerIdentity(ctx, exitID, route); err != nil {
			return err
		}
	}
	record.clearListener(plan.Port)
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(p.exits.registration(node), data)
}

func (p *exitPolicies) queueListener(ctx context.Context, node string, port uint16, draft listenerDraft, target relayExit, gateway string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(node)
	if err != nil || p.protocolPortReserved(node, port, draft.ID) || record.Relay == nil || !p.online(node) || !advertisesPort(record.ListenerPorts, port) {
		return errors.New("the selected relay has not enabled this port")
	}
	if pending, listenerExit := record.listenerAt(port); pending != nil {
		if pending.Route == draft.ID && listenerExit == draft.ExitID && pending.Identity.Gateway == gateway {
			if listenerApplied(record, pending) || time.Now().Unix() < pending.Identity.TokenExpires {
				return nil
			}
			token, err := target.invite(ctx, draft.ID)
			if err != nil {
				if enrolled, _ := target.hasPeer(ctx, draft.ID); enrolled {
					return nil
				}
				return errors.New("could not renew the relay invitation")
			}
			pending.Identity.Token = token
			pending.Identity.TokenExpires = time.Now().Add(enrollment.InvitationLifetime).Unix()
			data, err := json.Marshal(record)
			if err != nil {
				return err
			}
			return nodepolicy.WritePrivate(p.registration(node), data)
		}
		return errors.New("this relay port is already in use")
	}
	if !record.listenerAvailable(draft.ID) {
		return errors.New("this relay cannot add another listener for this route")
	}
	owner, err := p.listenerOwnerLocked(draft.ID)
	if err != nil {
		return errors.New("could not read prepared relay routes")
	}
	if owner != "" {
		return errors.New("this route ID is already reserved on another relay")
	}
	if record.Relay.Prepare != nil || record.Applied != record.Published {
		return errors.New("wait for the relay to apply its pending configuration")
	}
	token, err := target.invite(ctx, draft.ID)
	if err != nil || !archiveDigest.MatchString(token) {
		return errors.New("the selected exit could not issue a relay invitation")
	}
	var generation [16]byte
	if _, err := rand.Read(generation[:]); err != nil {
		return errors.New("could not create the listener generation")
	}
	record.addListener(nodepolicy.RelayListenerPlan{
		Route: draft.ID, Port: port,
		Identity: nodepolicy.RelayIdentityPlan{
			ID: hex.EncodeToString(generation[:]), URL: target.enrollmentURL(),
			Token: token, TokenExpires: time.Now().Add(enrollment.InvitationLifetime).Unix(), Gateway: gateway, ServerName: target.gatewayName(),
		},
	}, draft.ExitID)
	data, err := json.Marshal(record)
	if err != nil {
		return errors.New("could not encode the relay listener")
	}
	if err := nodepolicy.WritePrivate(p.registration(node), data); err != nil {
		return errors.New("could not save the relay listener")
	}
	return nil
}

func (p *exitPolicies) queueTransit(ctx context.Context, node string, port uint16, draft listenerDraft, gateway, bind string) error {
	p.mu.Lock()
	record, err := p.load(node)
	if err != nil || p.protocolPortReserved(node, port, draft.ID) || record.Relay == nil || record.Relay.Address == "" || !p.online(node) ||
		!advertisesPort(record.ListenerPorts, port) {
		p.mu.Unlock()
		return errors.New("the transit relay is not ready")
	}
	pending, listenerExit := record.listenerAt(port)
	if pending != nil {
		if pending.Route != draft.ID || pending.ForwardTo != gateway || pending.Bind != bind || listenerExit != draft.ExitID {
			p.mu.Unlock()
			return errors.New("the transit relay already has a different listener")
		}
	} else {
		if !record.listenerAvailable(draft.ID) {
			p.mu.Unlock()
			return errors.New("this relay cannot add another listener for this route")
		}
		var generation [16]byte
		if _, err := rand.Read(generation[:]); err != nil {
			p.mu.Unlock()
			return errors.New("could not create the transit generation")
		}
		record.addListener(nodepolicy.RelayListenerPlan{
			Route: draft.ID, Port: port, ForwardTo: gateway, Bind: bind,
			Identity: nodepolicy.RelayIdentityPlan{ID: hex.EncodeToString(generation[:])},
		}, draft.ExitID)
		data, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(p.registration(node), data) != nil {
			p.mu.Unlock()
			return errors.New("could not save the transit listener")
		}
	}
	listener, _ := record.listenerAt(port)
	generation := listener.Identity.ID
	p.mu.Unlock()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	wait, cancel := context.WithTimeout(ctx, 32*time.Second)
	defer cancel()
	for {
		select {
		case <-wait.Done():
			return errors.New("the transit relay has not acknowledged its port")
		case <-ticker.C:
			p.mu.Lock()
			record, err := p.load(node)
			ready := false
			if err == nil && p.online(node) && record.Relay != nil {
				listener, _ := record.listenerAt(port)
				ready = listenerApplied(record, listener) && listener.Identity.ID == generation
			}
			p.mu.Unlock()
			if ready {
				return nil
			}
		}
	}
}

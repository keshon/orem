package panel

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
)

func (p *panel) enableDirectProtocols(w http.ResponseWriter, r *http.Request, id string) {
	if p.exits == nil || p.enrollment == nil || !routeID.MatchString(id) {
		http.Error(w, "Choose a managed direct route.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	topology, err := p.readTopology(ctx)
	if err != nil {
		http.Error(w, "Unable to read routes.", http.StatusServiceUnavailable)
		return
	}
	index := slices.IndexFunc(topology.Routes, func(route setupRoute) bool { return route.ID == id })
	if index < 0 || len(topology.Routes[index].Hops) != 0 || topology.Routes[index].ExitID == "local" {
		http.Error(w, "Choose a native managed direct exit.", http.StatusConflict)
		return
	}
	route := topology.Routes[index]
	if route.Protocols != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	p.exits.mu.Lock()
	record, err := p.exits.load(route.ExitID)
	online := p.exits.online(route.ExitID)
	p.exits.mu.Unlock()
	if err != nil || !online || record.Node == nil || !record.Protocols || record.Node.ExitHost != route.Host {
		http.Error(w, "The native exit must be online and support all protocols.", http.StatusConflict)
		return
	}
	path, err := p.exits.reserveProtocols(controller.ProtocolReservation{ID: id, Nodes: []string{route.ExitID}}, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err = p.exits.waitProtocols(ctx, path); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	probe, err := newRouteProbe(id)
	if err != nil {
		http.Error(w, "Could not create a temporary probe.", http.StatusServiceUnavailable)
		return
	}
	// The existing HTTP gateway calls this route 'direct'; the new engines use its stable ID.
	probe.registry = strings.TrimSuffix(probe.registry, "\n") + ",direct\n"
	stage := &stagedReconnect{exitID: route.ExitID, probeRegistry: probe.registry, direct: true}
	release, err := p.exits.stagePolicy(ctx, stage)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer release()
	if err = p.enrollment.verifyRouteTraffic(ctx, route.Host, netip.AddrPortFrom(record.Node.Address, 443), probe); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err = p.verifyProtocolTraffic(ctx, route.Host, record.Node.Address, path.Public, id, probe); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	label := topology.Labels[id]
	if label == "" {
		label = id
	}
	p.writeRoute(w, append([]string{"route", "enable-protocols", id, label}, protocolArgs(path.Public)...))
}

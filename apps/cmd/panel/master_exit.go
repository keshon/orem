package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/netip"
	"time"

	"github.com/keshon/orem/apps/internal/stackstate"
)

// adoptMaster verifies the existing public ingress against the registered
// agent with a temporary identity before transferring catalog ownership.
func (p *panel) adoptMaster(w http.ResponseWriter, r *http.Request, id string) {
	if p.exits == nil || p.enrollment == nil || !exitID.MatchString(id) || id == "local" {
		http.Error(w, "Choose a registered master exit.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	catalog, err := stackstate.ReadCatalog(p.root)
	if err != nil || catalog.Master.ID != "" {
		http.Error(w, "Master exit is already managed or catalog is unavailable.", http.StatusConflict)
		return
	}
	p.exits.mu.Lock()
	record, err := p.exits.load(id)
	online := p.exits.online(id)
	p.exits.mu.Unlock()
	if err != nil || record.Node == nil || record.Node.ExitHost != catalog.Host || !online || !record.Protocols {
		http.Error(w, "Register the native agent with the master hostname and wait for its policy.", http.StatusConflict)
		return
	}
	path, err := p.exits.reserveProtocols(protocolReservation{ID: "direct", Nodes: []string{id}}, true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	err = p.exits.waitProtocols(ctx, path)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	probe := p.exits.healthProbe("direct", "direct")
	err = p.exits.waitHealthProbe(ctx, id, probe)
	if err != nil {
		http.Error(w, "Master agent did not acknowledge the probe policy.", http.StatusConflict)
		return
	}

	err = p.enrollment.verifyRouteTraffic(ctx, catalog.Host, netip.AddrPortFrom(record.Node.Address, 443), probe)
	if err == nil {
		err = p.verifyProtocolTraffic(ctx, catalog.Host, record.Node.Address, path.Public, "direct", probe)
	}
	for _, route := range catalog.Relays {
		if err != nil {
			break
		}
		if route.ExitID == "local" {
			relayProbe := p.exits.healthProbe(route.ID, route.ID)
			err = p.exits.waitHealthProbe(ctx, id, relayProbe)
			if err == nil {
				err = p.enrollment.verifyRouteTraffic(ctx, catalog.Host, route.Hops[0], relayProbe)
			}
			if err != nil {
				err = fmt.Errorf("route %s: %w", route.ID, err)
			}
		}
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(catalog.Topology())))
	label := catalog.Label("direct")
	if label == "" {
		label = "Direct"
	}
	args := []string{"route", "adopt-master", "direct", label, id, catalog.Host, revision}
	p.writeRoute(w, append(args, protocolArgs(path.Public)...))
}

func masterProjection(catalog stackstate.Catalog) exitRoute {
	master := exitRoute{ID: "direct", Host: catalog.Host, Logins: "*", RelayMembers: make(map[string]string), DirectProtocols: true}
	for _, route := range catalog.Relays {
		if route.ExitID == "local" {
			master.Relays = append(master.Relays, route.ID)
			master.RelayMembers[route.ID] = "*"
		}
	}
	return master
}

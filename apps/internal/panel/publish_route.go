package panel

import (
	"context"
	"net/http"
	"slices"

	"github.com/keshon/orem/apps/internal/controller"
)

func (p *panel) publishRoute(ctx context.Context, w http.ResponseWriter, plan routePlan) {
	draft, target, endpoint := plan.draft, plan.target, plan.endpoint
	previous, previousExit := plan.previous, plan.previousExit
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
		routes, err := controller.ReadExitRoutes(p.policies.registry)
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
		release, err = p.policies.stagePolicy(ctx, stage)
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
		if err := p.verifyProtocolTraffic(ctx, target.host, endpoint.Addr(), plan.protocols.Public, credentialRoute, probe); err != nil {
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
		args = append(args, protocolArgs(plan.protocols.Public)...)
	}
	if draft.Replace != "" {
		args = []string{"route", "replace-protocols", draft.Replace, draft.ExitID, draft.ID, draft.Revision}
		args = append(args, protocolArgs(plan.protocols.Public)...)
	}
	args = append(args, draft.Hop)
	for _, hop := range plan.hops {
		args = append(args, hop.Endpoint.String())
	}
	if draft.Replace != "" {
		cutover, stop := context.WithTimeout(context.Background(), commandTimeout)
		defer stop()
		_, err = p.routeCommand(cutover, args...)
		if err != nil {
			writeRouteFailure(w, err)
			return
		}
		p.policies.mu.Lock()
		err = p.policies.cleanupPublishedReplacements()
		p.policies.mu.Unlock()
		if err != nil {
			http.Error(w, "Route published. Retry to finish retiring its previous listeners.", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	p.writeRoute(w, args)
}

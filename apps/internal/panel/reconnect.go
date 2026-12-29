package panel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type reconnectPath struct {
	ID     string   `json:"id"`
	Label  string   `json:"label,omitempty"`
	Before []string `json:"before"`
	After  []string `json:"after"`
	Hops   []string `json:"hops"`
}

func (t stackTopology) reconnectPaths(hop, exitID, host string, transitPort uint16) ([]reconnectPath, error) {
	var paths []reconnectPath
	for _, route := range t.Routes {
		index := slices.Index(route.Hops, hop)
		if index == -1 {
			continue
		}
		if route.ExitID == exitID {
			return nil, errors.New("a path through this relay already uses the selected exit")
		}
		source := route.Host
		if source == "" {
			source = t.Exit
		}
		hops := slices.Clone(route.Hops[:index+1])
		for i := 1; transitPort != 0 && i < len(hops); i++ {
			original, err := netip.ParseAddrPort(hops[i])
			if err != nil {
				return nil, err
			}
			hops[i] = netip.AddrPortFrom(original.Addr(), transitPort).String()
		}
		paths = append(paths, reconnectPath{
			ID: route.ID, Label: t.Labels[route.ID], Hops: hops,
			Before: append(slices.Clone(route.Hops), source+":443"),
			After:  append(slices.Clone(hops), host+":443"),
		})
	}
	if len(paths) == 0 {
		return nil, errors.New("no configured routes use this relay")
	}
	return paths, nil
}

func reconnectRevision(revision, hop, exitID string, target relayExit, transitPort uint16) string {
	input := fmt.Sprintf("%s\n%s\n%s\n%s\n%d\n%d", revision, hop, exitID, target.host, target.port, transitPort)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(input)))
}

func (p *panel) reconnectRelay(w http.ResponseWriter, r *http.Request) {
	if p.enrollment == nil || p.policies == nil {
		http.NotFound(w, r)
		return
	}
	var input struct {
		Hop         string `json:"hop"`
		ExitID      string `json:"exitId"`
		Revision    string `json:"revision"`
		Route       string `json:"route"`
		TransitPort uint16 `json:"transitPort"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid reconnect request.", http.StatusBadRequest)
		return
	}
	endpoint, err := netip.ParseAddrPort(input.Hop)
	if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 {
		http.Error(w, "Choose a configured relay.", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	topology, err := p.readTopology(ctx)
	if err != nil {
		http.Error(w, "Unable to read the current topology.", http.StatusServiceUnavailable)
		return
	}
	action := r.PathValue("action")
	target, err := p.relayExit(input.ExitID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	revision := reconnectRevision(topology.Revision, endpoint.String(), input.ExitID, target, input.TransitPort)
	if action != "preview" && input.Revision != revision {
		http.Error(w, "Setup or the selected path changed. Review the affected routes again.", http.StatusConflict)
		return
	}
	paths, err := topology.reconnectPaths(endpoint.String(), input.ExitID, target.host, input.TransitPort)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}

	switch action {
	case "prepare-identity":
		index := slices.IndexFunc(paths, func(path reconnectPath) bool { return path.ID == input.Route })
		if index < 0 {
			http.Error(w, "That route is outside this reconnect.", http.StatusBadRequest)
			return
		}
		gateway := net.JoinHostPort(target.host, strconv.Itoa(int(target.port)))
		if len(paths[index].Hops) > 1 {
			gateway = paths[index].Hops[1]
		}
		err = p.policies.prepareRelay(ctx, input.Route, gateway, target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case "preview":
		ready := p.verifyReconnect(ctx, target, paths, false) == nil
		writeJSON(w, http.StatusOK, struct {
			Revision string          `json:"revision"`
			Host     string          `json:"host"`
			Gateway  string          `json:"gateway"`
			Routes   []reconnectPath `json:"routes"`
			Ready    bool            `json:"ready"`
		}{revision, target.host, net.JoinHostPort(target.host, strconv.Itoa(int(target.port))), paths, ready})
	case "invite", "replace":
		if !slices.ContainsFunc(paths, func(path reconnectPath) bool { return path.ID == input.Route }) {
			http.Error(w, "That route is outside this reconnect.", http.StatusBadRequest)
			return
		}
		var invitation struct {
			Token string `json:"token"`
		}
		if action == "replace" {
			p.policies.mu.Lock()
			defer p.policies.mu.Unlock()
			pending := p.policies.staged != nil && p.policies.staged.exitID == input.ExitID &&
				slices.Contains(p.policies.staged.routes, input.Route)
			if pending {
				http.Error(w, "The exit is applying this route. Refresh Setup and retry.", http.StatusConflict)
				return
			}
		}
		err = target.control(ctx, http.MethodPost, action, input.Route, &invitation)
		if err != nil || !archiveDigest.MatchString(invitation.Token) {
			if action == "replace" {
				http.Error(w, "The key can only be replaced for an enrolled route that is inactive on the target exit.", http.StatusConflict)
				return
			}
			http.Error(w, "Could not issue an invitation. If the entry is already enrolled, continue to Apply.", http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, invitation)
	case "apply":
		err = p.verifyReconnect(ctx, target, paths, false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		args := []string{endpoint.String(), input.ExitID, topology.Revision, strconv.Itoa(int(input.TransitPort))}
		prepare, stop := context.WithTimeout(r.Context(), 45*time.Second)
		defer stop()
		release, err := p.stageReconnect(prepare, input.ExitID, args, paths)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		defer release()
		err = p.verifyReconnect(prepare, target, paths, true)
		if err != nil || prepare.Err() != nil {
			http.Error(w, "The prepared entry did not pass its final check. The current binding is still active.", http.StatusConflict)
			return
		}
		p.writeRoute(w, append([]string{"route", "commit-reconnect"}, args...))
	default:
		http.NotFound(w, r)
	}
}

func (p *panel) stageReconnect(ctx context.Context, exitID string, args []string, paths []reconnectPath) (func(), error) {
	command := append([]string{"route", "plan-reconnect"}, args...)
	config, err := p.routeCommand(ctx, command...)
	if err != nil {
		return nil, errors.New("the exact route could not be prepared; review Setup again")
	}
	routes, err := controller.ParseExitRoutes(string(config))
	if err != nil {
		return nil, errors.New("the candidate route configuration is invalid")
	}
	route, exists := routes[exitID]
	if !exists {
		return nil, errors.New("the candidate exit is missing")
	}

	stage := &stagedReconnect{exitID: exitID, grants: make(map[string]string, len(paths))}
	for _, path := range paths {
		stage.routes = append(stage.routes, path.ID)
		stage.grants[path.ID] = route.RelayMembers[path.ID]
	}
	return p.policies.stagePolicy(ctx, stage)
}

func (p *policyService) stagePolicy(ctx context.Context, stage *stagedReconnect) (func(), error) {
	p.mu.Lock()
	if p.staged != nil {
		p.mu.Unlock()
		return nil, errors.New("another route change is waiting for its exit")
	}
	if p.recovering[stage.exitID] || p.policyRecovery[stage.exitID] {
		p.mu.Unlock()
		return nil, errors.New("the exit is restoring the committed route policy after a controller restart")
	}
	marker := filepath.Join(p.dir, stage.exitID+".stage")
	err := nodepolicy.WritePrivate(marker, []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"))
	if err != nil {
		p.mu.Unlock()
		return nil, err
	}
	p.staged = stage
	p.mu.Unlock()
	release := func() {
		p.mu.Lock()
		p.staged = nil
		p.mu.Unlock()
	}

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			release()
			return nil, errors.New("the exit did not acknowledge the prepared route policy")
		case <-ticker.C:
			p.mu.Lock()
			record, err := fleet.Load(p.dir, stage.exitID)
			applied := err == nil && stage.version > 0 && record.Applied >= stage.version && p.online(stage.exitID)
			p.mu.Unlock()
			if applied {
				return release, nil
			}
		}
	}
}

func (p *panel) verifyReconnect(ctx context.Context, target relayExit, paths []reconnectPath, policyRequired bool) error {
	failures := make([]error, len(paths))
	var checks sync.WaitGroup
	for i, path := range paths {
		checks.Go(func() {
			err := p.verifyManagedEntry(ctx, target, path.ID, path.Hops[0], policyRequired)
			if err != nil {
				failures[i] = fmt.Errorf("%s: %w", path.ID, err)
			}
		})
	}
	checks.Wait()
	return errors.Join(failures...)
}

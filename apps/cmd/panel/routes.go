package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/keshon/orem/apps/internal/stackstate"
)

var topologyNodeID = regexp.MustCompile(`^(exit:[a-z][a-z0-9-]{0,62}|relay:[0-9.]+:[0-9]{1,5})$`)
var exitHostname = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)

var routeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func (p *panel) setUserRoutes(w http.ResponseWriter, r *http.Request) {
	var input struct {
		All bool     `json:"all"`
		IDs []string `json:"ids"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || input.All == (len(input.IDs) > 0) {
		http.Error(w, "Choose all routes or select at least one route.", http.StatusBadRequest)
		return
	}
	for _, id := range input.IDs {
		if !routeID.MatchString(id) {
			http.Error(w, "Invalid route ID.", http.StatusBadRequest)
			return
		}
	}

	if input.All {
		input.IDs = []string{"--all"}
	}
	p.change(w, r, "routes", r.PathValue("name"), input.IDs...)
}

func (p *panel) saveRoute(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Action string   `json:"action"`
		ID     string   `json:"id"`
		Label  string   `json:"label"`
		Hops   []string `json:"hops"`
		ExitID string   `json:"exitId"`
		Host   string   `json:"host"`
	}
	body := http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid route data.", http.StatusBadRequest)
		return
	}
	if input.Action == "adopt-master" {
		p.adoptMaster(w, r, input.ExitID)
		return
	}
	if input.Action == "enable-protocols" {
		p.enableDirectProtocols(w, r, input.ID)
		return
	}
	if input.Action == "remove" {
		p.removeSetupRoute(w, input.ID)
		return
	}

	label := strings.TrimSpace(input.Label)
	validAction := input.Action == "exit" || input.Action == "create" || input.Action == "edit" || input.Action == "rename"
	validLabel := label != "" && len(label) <= 192 && strings.IndexFunc(label, unicode.IsControl) == -1
	if !validAction || !validLabel || !routeID.MatchString(input.ID) || len(input.Hops) > 8 {
		http.Error(w, "Invalid route action, ID, name or hop count.", http.StatusBadRequest)
		return
	}

	if input.Action == "exit" {
		host := strings.ToLower(strings.TrimSpace(input.Host))
		if p.exits == nil || !exitID.MatchString(input.ExitID) || input.ExitID == "local" ||
			len(input.Hops) != 0 || !validExitHostname(host) {
			http.Error(w, "Choose a registered exit and enter its DNS hostname.", http.StatusBadRequest)
			return
		}
		p.exits.mu.Lock()
		record, err := p.exits.load(input.ExitID)
		online := p.exits.online(input.ExitID)
		p.exits.mu.Unlock()
		if err != nil || !record.isExit() || len(record.Logins) == 0 {
			http.Error(w, "Register the exit and grant access first.", http.StatusConflict)
			return
		}
		if record.Node != nil && record.Node.ExitHost != "" && (host != record.Node.ExitHost || !online || record.Applied == 0) {
			http.Error(w, "Use the registered exit hostname after the node applies its first policy.", http.StatusConflict)
			return
		}
		if record.Node != nil && record.Node.ExitHost != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			err = p.verifyExitIngress(ctx, record.Node)
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		p.writeRoute(w, []string{"route", "exit", input.ID, label, input.ExitID, host, strings.Join(record.Logins, ",")})
		return
	}

	// Let ctl complete publication or recovery even if the browser disconnects.
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	if p.exits != nil && input.Action == "create" {
		listener, err := p.exits.hasManagedListener(input.ID)
		if err != nil {
			http.Error(w, "Could not read the node registry.", http.StatusServiceUnavailable)
			return
		}
		if listener {
			http.Error(w, "Verify and publish this route from the managed relay flow.", http.StatusConflict)
			return
		}
	}

	if p.enrollment != nil && input.Action == "edit" {
		topology, err := p.readTopology(ctx)
		if err != nil {
			http.Error(w, "Could not read the current route.", http.StatusServiceUnavailable)
			return
		}
		index := slices.IndexFunc(topology.Routes, func(route setupRoute) bool { return route.ID == input.ID })
		if index < 0 || !slices.Equal(topology.Routes[index].Hops, input.Hops) {
			http.Error(w, "Use Reconnect to prepare and verify a change to an enrolled route.", http.StatusConflict)
			return
		}
		p.writeRoute(w, []string{"route", "rename", input.ID, label})
		return
	}

	if p.exits != nil && input.Action == "edit" {
		routes, err := readExitRoutes(p.exits.registry)
		if err != nil {
			http.Error(w, "Could not read the current exit assignment.", http.StatusServiceUnavailable)
			return
		}
		assignment := "local"
		for node, spec := range routes {
			if slices.Contains(spec.Relays, input.ID) {
				assignment = node
				break
			}
		}
		if input.ExitID != "" && input.ExitID != assignment {
			http.Error(w, "Create a new route to enroll an entry at a different exit.", http.StatusConflict)
			return
		}
		input.ExitID = assignment
	}
	if input.ExitID != "" && input.ExitID != "local" {
		p.saveManagedRelay(w, ctx, input.Action, input.ID, label, input.ExitID, input.Hops)
		return
	}

	verify := p.enrollment != nil && input.Action == "create"
	if verify {
		if len(input.Hops) == 0 {
			http.Error(w, "Enter a relay address.", http.StatusBadRequest)
			return
		}
		err = p.enrollment.verify(ctx, input.ID, input.Hops[0])
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	args := append([]string{"route", input.Action, input.ID, label}, input.Hops...)
	p.writeRoute(w, args)
}

func (p *panel) removeSetupRoute(w http.ResponseWriter, id string) {
	if !routeID.MatchString(id) || id == "direct" || id == "relay" || id == "routes" {
		http.Error(w, "Choose a named relay route.", http.StatusBadRequest)
		return
	}
	if p.exits == nil {
		p.writeRoute(w, []string{"route", "remove", id})
		return
	}

	p.exits.mu.Lock()
	defer p.exits.mu.Unlock()
	if stage := p.exits.staged; stage != nil {
		busy := slices.Contains(stage.routes, id)
		for _, logical := range stage.logicalIDs {
			busy = busy || logical == id
		}
		if busy {
			http.Error(w, "Wait for the current route checks to finish.", http.StatusConflict)
			return
		}
	}
	paths, err := p.exits.protocolPaths()
	if err != nil {
		http.Error(w, "Could not read the protocol reservations.", http.StatusServiceUnavailable)
		return
	}
	var retire []protocolPath
	for _, path := range paths {
		if path.Route == id || path.Engine.CredentialRoute == id {
			retire = append(retire, path)
		}
	}
	nodes, err := p.exits.statusesLocked()
	if err != nil {
		http.Error(w, "Could not read the node registry.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := p.ctlCommand(ctx, "route", "remove", id)
	_, err = cmd.Output()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || strings.TrimSpace(string(exit.Stderr)) != "Error: Unknown relay route") {
		writeRouteFailure(w, err)
		return
	}

	if len(retire) > 0 {
		for _, path := range retire {
			err = p.exits.retireProtocolPath(path)
			if err != nil {
				http.Error(w, "Route removed but a protocol reservation could not be released. Retry removal.", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	for _, node := range nodes {
		if node.Relay == nil {
			continue
		}
		err = p.releaseRouteListeners(ctx, node.ID, id)
		if err != nil {
			http.Error(w, "Route removed but a relay reservation could not be released. Retry removal.", http.StatusServiceUnavailable)
			return
		}
	}
	err = p.exits.removeLinks(id)
	if err != nil {
		http.Error(w, "Route removed but private link reservation could not be released. Retry removal.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) saveManagedRelay(w http.ResponseWriter, ctx context.Context, action, id, label, exitID string, hops []string) {
	if p.enrollment == nil || (action != "create" && action != "edit") || len(hops) == 0 || action == "create" && id == "relay" {
		http.Error(w, "Choose an enrolled relay route and a managed exit.", http.StatusBadRequest)
		return
	}
	target, err := p.relayExit(exitID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	err = p.verifyManagedEntry(ctx, target, id, hops[0], false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	args := []string{"route", action, id, label}
	if action == "create" {
		args = []string{"route", "create-to", id, label, exitID}
	}
	p.writeRoute(w, append(args, hops...))
}

func (p *panel) renameNode(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID    string  `json:"id"`
		Label string  `json:"label"`
		Code  *string `json:"code"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	err := decoder.Decode(&input)
	label := strings.TrimSpace(input.Label)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !topologyNodeID.MatchString(input.ID) ||
		label == "" || len(label) > 192 || strings.IndexFunc(label, unicode.IsControl) != -1 {
		http.Error(w, "Enter a valid node name.", http.StatusBadRequest)
		return
	}
	args := []string{"route", "node-label", input.ID, label}
	if input.Code != nil {
		args = append(args, strings.ToUpper(strings.TrimSpace(*input.Code)))
	}
	p.writeRoute(w, args)
}

func (p *panel) writeRoute(w http.ResponseWriter, args []string) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := p.ctlCommand(ctx, args...)
	_, err := cmd.Output()
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeRouteFailure(w, err)
}

func writeRouteFailure(w http.ResponseWriter, err error) {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		message := strings.TrimSpace(string(exit.Stderr))
		if strings.HasPrefix(message, "Error: ") {
			http.Error(w, strings.TrimPrefix(message, "Error: "), http.StatusConflict)
			return
		}
	}
	http.Error(w, "Unable to save the route. Refresh Setup before retrying.", http.StatusServiceUnavailable)
}

func validExitHostname(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || !exitHostname.MatchString(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

type exitRoute struct {
	ID              string
	Host            string
	Logins          string
	Relays          []string
	RelayMembers    map[string]string
	DirectProtocols bool
	LogicalIDs      map[string]string
}

func readExitRoutes(path string) (map[string]exitRoute, error) {
	file, err := os.ReadFile(filepath.Join(filepath.Dir(path), "routes.conf"))
	if errors.Is(err, os.ErrNotExist) {
		file, err = os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(path)), "routes.conf"))
	}
	if errors.Is(err, os.ErrNotExist) {
		return map[string]exitRoute{}, nil
	}
	if err != nil {
		return nil, err
	}
	return parseExitRoutes(string(file))
}

func parseExitRoutes(config string) (map[string]exitRoute, error) {
	catalog, err := stackstate.ParseCatalog(config, "", "", "")
	if err != nil {
		return nil, err
	}
	routes := make(map[string]exitRoute)
	exits := catalog.Exits
	if catalog.Master.ID != "" {
		exits = append([]stackstate.Route{catalog.Master}, exits...)
	}
	for _, exit := range exits {
		routes[exit.ExitID] = exitRoute{ID: exit.ID, Host: exit.Host, Logins: exit.Members, RelayMembers: make(map[string]string), DirectProtocols: exit.Protocols != nil}
	}
	for _, relay := range catalog.Relays {
		if relay.ExitID == "local" {
			continue
		}
		route := routes[relay.ExitID]
		listener := relay.ListenerID()
		route.Relays = append(route.Relays, listener)
		route.RelayMembers[listener] = relay.Members
		if relay.Generation != "" {
			if route.LogicalIDs == nil {
				route.LogicalIDs = make(map[string]string)
			}
			route.LogicalIDs[listener] = relay.ID
		}
		routes[relay.ExitID] = route
	}
	return routes, nil
}

func (route exitRoute) project(registry string, relayCapable bool) string {
	if route.ID == "" {
		return registry
	}
	var selected strings.Builder
	for row := range strings.SplitSeq(registry, "\n") {
		account := stackstate.ParseAccount(row)
		if account.FieldCount < 3 {
			continue
		}
		var grants []string
		if account.AllowsGrant(route.ID, stackstate.Member(route.Logins, account.Login)) {
			grants = append(grants, "direct")
			if route.DirectProtocols && route.ID != "direct" {
				grants = append(grants, route.ID)
			}
		}
		if relayCapable {
			for _, id := range route.Relays {
				members, explicit := route.RelayMembers[id]
				if !explicit {
					members = route.Logins
				}
				logical := id
				if route.LogicalIDs[id] != "" {
					logical = route.LogicalIDs[id]
				}
				if account.AllowsGrant(logical, stackstate.Member(members, account.Login)) {
					grants = append(grants, id)
				}
			}
		}
		fields := strings.Split(row, ":")
		if len(grants) == 0 {
			continue
		}
		if len(fields) == 3 {
			fields = append(fields, "enabled", "", "", "")
		}
		for len(fields) < 7 {
			fields = append(fields, "")
		}
		fields[6] = strings.Join(grants, ",")
		selected.WriteString(strings.Join(fields, ":") + "\n")
	}
	return selected.String()
}

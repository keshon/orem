package panel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/keshon/orem/apps/internal/controller"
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

	validAction := input.Action == "exit" || input.Action == "create" || input.Action == "edit"
	if !validAction || !routeID.MatchString(input.ID) || len(input.Hops) > 8 {
		http.Error(w, "Invalid route action, ID or hop count.", http.StatusBadRequest)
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
		p.writeRoute(w, []string{"route", "exit", input.ID, input.ExitID, host, strings.Join(record.Logins, ",")})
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
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if p.exits != nil && input.Action == "edit" {
		routes, err := controller.ReadExitRoutes(p.exits.registry)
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
		p.saveManagedRelay(w, ctx, input.Action, input.ID, input.ExitID, input.Hops)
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
	args := append([]string{"route", input.Action, input.ID}, input.Hops...)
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
	var retire []controller.ProtocolPath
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
	_, err = p.routeCommand(ctx, "route", "remove", id)
	if err != nil && err.Error() != "Unknown relay route" {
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

func (p *panel) saveManagedRelay(w http.ResponseWriter, ctx context.Context, action, id, exitID string, hops []string) {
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
	args := []string{"route", action, id}
	if action == "create" {
		args = []string{"route", "create-to", id, exitID}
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
		args = append(args, strings.TrimSpace(*input.Code))
	}
	p.writeRoute(w, args)
}

func (p *panel) writeRoute(w http.ResponseWriter, args []string) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	_, err := p.routeCommand(ctx, args...)
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeRouteFailure(w, err)
}

func (p *panel) saveProtocolSwitches(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Disabled []string `json:"disabled"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	if err != nil || input.Disabled == nil || len(input.Disabled) > 3 || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid protocol settings.", http.StatusBadRequest)
		return
	}
	value := strings.Join(input.Disabled, ",")
	for _, protocol := range input.Disabled {
		if protocol != string(stackstate.VLESS) && protocol != string(stackstate.Trojan) && protocol != string(stackstate.Hysteria2) {
			http.Error(w, "Invalid protocol settings.", http.StatusBadRequest)
			return
		}
	}
	if len(input.Disabled) == 0 {
		value = "none"
	}
	disabled, err := stackstate.ParseDisabledProtocols(value)
	if err != nil {
		http.Error(w, "Invalid protocol settings.", http.StatusBadRequest)
		return
	}
	stack, err := stackstate.Read(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	affected, err := p.emptySubscriptions(stack, disabled)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(affected) > 0 {
		http.Error(w, "This change would leave these users without subscription profiles: "+strings.Join(affected, ", ")+". Adjust their filters in Users first.", http.StatusConflict)
		return
	}
	p.writeRoute(w, []string{"route", "protocol-switches", value})
}

func writeRouteFailure(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusConflict)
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

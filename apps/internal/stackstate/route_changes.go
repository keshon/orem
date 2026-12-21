package stackstate

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Topology uses the established wire format, including its ordering and final newline.
func (c Catalog) Topology() string {
	var out strings.Builder
	relay := ""
	if r, ok := c.Route("relay"); ok {
		relay = r.Hops[0].Addr().String()
	}
	fmt.Fprintf(&out, "%s\t%s\t%s\n", c.Host, relay, c.Ingress)
	for _, r := range c.Relays {
		fmt.Fprint(&out, r.ID)
		for _, hop := range r.Hops {
			fmt.Fprint(&out, " ", hop)
		}
		fmt.Fprintln(&out)
	}
	if c.Disabled != 0 {
		fmt.Fprintf(&out, "@disabled-protocols\t%d\n", c.Disabled)
	}
	for _, v := range c.Labels {
		fmt.Fprintf(&out, "@label\t%s\t%s\n", v.Key, v.Value)
	}
	for _, r := range c.Routes() {
		if r.Protocols != nil {
			fmt.Fprintf(&out, "@protocols\t%s\t%s\n", r.ID, r.Protocols.String())
		}
		if r.Generation != "" {
			fmt.Fprintf(&out, "@generation\t%s\t%s\n", r.ID, r.Generation)
		}
	}
	if c.Master.ID != "" {
		fmt.Fprintf(&out, "@master-exit\t%s\t%s\n", c.Master.ExitID, c.Master.Host)
	}
	for _, r := range c.Exits {
		fmt.Fprintf(&out, "@exit-route\t%s\t%s\t%s\n", r.ID, r.ExitID, r.Host)
	}
	for _, id := range c.RemoteRelayIDs {
		r, _ := c.Route(id)
		fmt.Fprintf(&out, "@relay-exit\t%s\t%s\t%s\n", r.ID, r.ExitID, r.Host)
	}
	for _, v := range c.NodeLabels {
		fmt.Fprintf(&out, "@node-label\t%s\t%s\n", v.Key, v.Value)
	}
	for _, v := range c.NodeCodes {
		fmt.Fprintf(&out, "@node-id\t%s\t%s\n", v.Key, v.Value)
	}
	keys := make([]string, 0, len(c.Names))
	for id := range c.Names {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	for _, id := range keys {
		name := c.Names[id]
		fmt.Fprintf(&out, "@coded-route\t%s\t%s\t%s\n", id, name.Caption, name.Profile)
	}
	return out.String()
}

// Change produces a validated candidate without altering the published state.
func (c Catalog) Change(accounts []Account, action string, args []string) (string, error) {
	var lines []string
	if c.raw != "" {
		lines = strings.Split(strings.TrimSuffix(c.raw, "\n"), "\n")
	}
	if action == "protocol-switches" {
		if len(args) != 1 {
			return "", errors.New("expected disabled protocols")
		}
		if _, err := ParseDisabledProtocols(args[0]); err != nil {
			return "", err
		}
		lines = slices.DeleteFunc(lines, func(line string) bool {
			fields := strings.Fields(line)
			return len(fields) >= 2 && fields[0] == "#" && fields[1] == "disabled-protocols"
		})
		return c.candidate(append(lines, "# disabled-protocols "+args[0]))
	}
	if action == "plan-reconnect" || action == "commit-reconnect" {
		return c.reconnect(lines, args)
	}
	if len(args) == 0 {
		return "", errors.New("expected route ID")
	}
	id := args[0]
	if action == "remove" {
		route, exists := c.Route(id)
		if !exists || id == "direct" || id == "relay" || len(route.Hops) == 0 {
			return "", errors.New("Choose a named relay route")
		}
		for _, a := range accounts {
			if a.Routes != "" && a.AllowsGrant(id, false) {
				return "", errors.New("Remove this route from explicit user grants first")
			}
		}
		return c.candidate(removeRouteLines(lines, id, true))
	}
	if len(args) < 2 || !validLabel(args[1]) {
		return "", errors.New("invalid route display name")
	}
	label := args[1]
	values := args[2:]
	if action == "node-label" {
		return c.changeNode(lines, id, label, values)
	}
	if !routeID.MatchString(id) || id == "routes" {
		return "", errors.New("Invalid route ID")
	}
	existing, exists := c.Route(id)
	if action == "replace-protocols" {
		if !exists || len(existing.Hops) == 0 || len(values) < 9 || !nodeID.MatchString(values[0]) || !validRouteID(values[1]) || values[1] == existing.ListenerID() {
			return "", errors.New("invalid replacement route")
		}
		revision := fmt.Sprintf("%x", sha256.Sum256([]byte(c.Topology())))
		if revision != values[2] {
			return "", errors.New("Setup changed. Review the replacement path again.")
		}
		plan, err := ParseProtocolProfiles(strings.Join(values[3:8], " "))
		if err != nil {
			return "", err
		}
		members := existing.Members
		if members == "" {
			members = "*"
		}
		lines = removeRouteLines(lines, id, true)
		lines = append(lines, "# relay-exit "+id+" "+values[0]+" @"+members+" "+strings.Join(values[8:], " "), "# label "+id+" "+label, "# protocols "+id+" "+plan.String(), "# generation "+id+" "+values[1])
		return c.candidate(lines)
	}
	if action == "adopt-master" {
		if id != "direct" || c.Master.ID != "" || len(values) != 8 || !nodeID.MatchString(values[0]) || values[1] != c.Host {
			return "", errors.New("invalid master exit adoption")
		}
		revision := fmt.Sprintf("%x", sha256.Sum256([]byte(c.Topology())))
		if revision != values[2] {
			return "", errors.New("Setup changed. Review master exit adoption again")
		}
		plan, err := ParseProtocolProfiles(strings.Join(values[3:], " "))
		if err != nil {
			return "", err
		}
		// Materialize the legacy implicit relay so the policy projection can read
		// the same route even without dotenv context.
		if c.legacy != "" {
			found := slices.ContainsFunc(lines, func(line string) bool {
				fields := strings.Fields(line)
				return len(fields) > 0 && fields[0] == "relay"
			})
			if !found {
				lines = append(lines, "relay "+c.legacy+":443")
			}
		}
		return c.candidate(append(lines, "# master-exit "+values[0]+" "+values[1], "# protocols direct "+plan.String()))
	}
	if action == "enable-protocols" {
		if !exists || existing.ExitID == "local" || len(existing.Hops) != 0 || existing.Protocols != nil {
			return "", errors.New("choose an existing managed direct route without protocol profiles")
		}
		plan, err := ParseProtocolProfiles(strings.Join(values, " "))
		if err != nil {
			return "", err
		}
		return c.candidate(append(lines, "# protocols "+id+" "+plan.String()))
	}
	node := ""
	var protocolMetadata string
	if action == "create-to-protocols" {
		if len(values) < 7 {
			return "", errors.New("missing verified protocol details")
		}
		plan, err := ParseProtocolProfiles(strings.Join(values[1:6], " "))
		if err != nil {
			return "", err
		}
		protocolMetadata = "# protocols " + id + " " + plan.String()
		values = append([]string{values[0]}, values[6:]...)
		action = "create-to"
	}
	if action == "create-to" {
		if len(values) < 2 || id == "relay" || !nodeID.MatchString(values[0]) {
			return "", errors.New("Choose a managed exit node")
		}
		node, values = values[0], values[1:]
		action = "create"
	}
	switch action {
	case "exit":
		if exists || id == "relay" || len(values) != 3 || !nodeID.MatchString(values[0]) || !validHost(values[1]) || values[1] == c.Host || !validMembers(values[2], false) {
			return "", errors.New("invalid or duplicate managed exit route")
		}
		lines = append(lines, "", fmt.Sprintf("# exit-route %s %s %s %s", id, values[0], values[1], values[2]), "# label "+id+" "+label)
		return c.candidate(lines)
	case "create":
		if exists || id == "relay" || len(values) == 0 {
			return "", errors.New("Route ID already exists or missing entry")
		}
	case "edit":
		if existing.Protocols != nil {
			return "", errors.New("recreate the managed protocol listeners before editing this path")
		}
		if !exists || id == "direct" || len(existing.Hops) == 0 || len(values) == 0 {
			return "", errors.New("Unknown or invalid relay route")
		}
	case "rename":
		if !exists || len(values) != 0 {
			return "", errors.New("Unknown route or unexpected endpoints")
		}
	default:
		return "", errors.New("unknown route operation")
	}
	row := id
	if node != "" {
		row = "# relay-exit " + id + " " + node
	}
	if len(values) > 0 {
		row += " " + strings.Join(values, " ")
	}
	changed := make([]string, 0, len(lines)+2)
	replaced := false
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "#" && fields[1] == "label" && fields[2] == id {
			continue
		}
		if action == "edit" && len(fields) >= 5 && fields[0] == "#" && fields[1] == "relay-exit" && fields[2] == id {
			prefix := "# relay-exit " + id + " " + fields[3]
			if strings.HasPrefix(fields[4], "@") {
				prefix += " " + fields[4]
			}
			changed = append(changed, prefix+" "+strings.Join(values, " "))
			replaced = true
			continue
		}
		if action == "edit" && len(fields) > 0 && fields[0] == id {
			changed = append(changed, row)
			replaced = true
			continue
		}
		changed = append(changed, line)
	}
	if action == "create" || action == "edit" && !replaced {
		changed = append(changed, row)
	}
	// Preserve the anonymous legacy relay profile on its first edit.
	if action != "edit" || id != "relay" || label != "Two-hop" || c.Label("relay") != "" {
		changed = append(changed, "# label "+id+" "+label)
	}
	if protocolMetadata != "" {
		changed = append(changed, protocolMetadata)
	}
	return c.candidate(changed)
}

func (c Catalog) changeNode(lines []string, id, label string, values []string) (string, error) {
	if !nodeLabelKey.MatchString(id) || len(values) > 1 {
		return "", errors.New("Invalid node ID")
	}
	codeKey := id
	if strings.HasPrefix(id, "relay:") {
		host, _, _ := strings.Cut(strings.TrimPrefix(id, "relay:"), ":")
		codeKey = "relay:" + host
	}
	if len(values) == 1 && values[0] != "" && !shortCode.MatchString(values[0]) {
		return "", errors.New("invalid short node ID")
	}
	changed := make([]string, 0, len(lines)+2)
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "#" {
			nameMatches := fields[2] == codeKey || strings.HasPrefix(codeKey, "relay:") && strings.HasPrefix(fields[2], codeKey+":")
			if fields[1] == "node-label" && nameMatches || len(values) == 1 && fields[1] == "node-id" && fields[2] == codeKey {
				continue
			}
		}
		changed = append(changed, line)
	}
	changed = append(changed, "# node-label "+codeKey+" "+label)
	if len(values) == 1 && values[0] != "" {
		changed = append(changed, "# node-id "+codeKey+" "+values[0])
	}
	return c.candidate(changed)
}

func removeRouteLines(lines []string, id string, label bool) []string {
	return slices.DeleteFunc(lines, func(line string) bool {
		f := strings.Fields(line)
		return len(f) > 0 && f[0] == id || len(f) >= 3 && f[0] == "#" && f[2] == id && (f[1] == "relay-exit" || label && (f[1] == "label" || f[1] == "protocols" || f[1] == "generation"))
	})
}

func (c Catalog) reconnect(lines, args []string) (string, error) {
	if len(args) != 4 {
		return "", errors.New("invalid reconnect operation")
	}
	hop, err := netip.ParseAddrPort(args[0])
	if err != nil || !hop.Addr().Is4() || !nodeID.MatchString(args[1]) {
		return "", errors.New("Invalid relay or exit ID")
	}
	port, err := strconv.ParseUint(args[3], 10, 16)
	if err != nil || strconv.FormatUint(port, 10) != args[3] {
		return "", errors.New("Invalid transit port")
	}
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(c.Topology())))
	if revision != args[2] {
		return "", errors.New("Setup changed. Review the affected routes again.")
	}
	var moved []string
	for _, route := range c.Relays {
		index := slices.Index(route.Hops, hop)
		if index < 0 {
			continue
		}
		if route.Protocols != nil {
			return "", errors.New("recreate the managed protocol listeners before reconnecting this path")
		}
		if route.ExitID == args[1] {
			return "", errors.New("A path through this relay already uses the selected exit")
		}
		members := route.Members
		if members == "" {
			members = "*"
		}
		row := []string{"#", "relay-exit", route.ID, args[1], "@" + members}
		for i, endpoint := range route.Hops[:index+1] {
			if i > 0 && port != 0 {
				endpoint = netip.AddrPortFrom(endpoint.Addr(), uint16(port))
			}
			row = append(row, endpoint.String())
		}
		moved = append(moved, strings.Join(row, " "))
		lines = removeRouteLines(lines, route.ID, false)
	}
	if len(moved) == 0 {
		return "", errors.New("No routes use this relay")
	}
	return c.candidate(append(lines, moved...))
}

func (c Catalog) candidate(lines []string) (string, error) {
	raw := strings.Join(lines, "\n")
	if raw != "" {
		raw += "\n"
	}
	_, err := ParseCatalog(raw, c.Host, c.legacy, c.Ingress)
	if err != nil {
		return "", err
	}
	return raw, nil
}

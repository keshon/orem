package stackstate

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var routeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var nodeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var hostName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)
var nodeLabelKey = regexp.MustCompile(`^(exit:[a-z][a-z0-9-]*|relay:[0-9.]+(:[0-9]+)?)$`)
var nodeCodeKey = regexp.MustCompile(`^(exit:[a-z][a-z0-9-]*|relay:[0-9.]+)$`)
var loginPattern = regexp.MustCompile(`^u[0-9a-f]{16}$`)

// Route describes the stable route identity, ordered relay listeners and destination.
type Route struct {
	ID         string
	ExitID     string
	Host       string
	Hops       []netip.AddrPort
	Members    string
	Protocols  *HysteriaConfig
	Generation string
}

func (r Route) ListenerID() string {
	if r.Generation != "" {
		return r.Generation
	}
	return r.ID
}

type NamedValue struct{ Key, Value string }

type RouteName struct {
	Caption string `json:"caption"`
	Profile string `json:"profile"`
}

// Catalog maintains storage order so topology revisions and existing subscriptions stay stable.
type Catalog struct {
	Host           string
	Master         Route
	Ingress        string
	Relays         []Route
	Exits          []Route
	Labels         []NamedValue
	NodeLabels     []NamedValue
	NodeCodes      []NamedValue
	Names          map[string]RouteName
	RemoteRelayIDs []string
	raw            string
	legacy         string
	RouteAccess    bool
	Disabled       DisabledProtocols
}

// ParseCandidate retains the environment and legacy route of the current catalog.
func (c Catalog) ParseCandidate(raw string) (Catalog, error) {
	next, err := ParseCatalog(raw, c.Host, c.legacy, c.Ingress)
	next.RouteAccess = c.RouteAccess
	return next, err
}

func LoadCatalog(path, host, legacy, ingress string) (Catalog, error) {
	if path == "" {
		return ParseCatalog("", host, legacy, ingress)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ParseCatalog("", host, legacy, ingress)
	}
	if err != nil {
		return Catalog{}, err
	}
	if !info.Mode().IsRegular() {
		return Catalog{}, errors.New("route configuration must be a regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Catalog{}, err
	}
	return ParseCatalog(string(raw), host, legacy, ingress)
}

func (c Catalog) Direct() Route {
	if c.Master.ID != "" {
		return c.Master
	}
	return Route{ID: "direct", ExitID: "local", Host: c.Host}
}
func (c Catalog) Routes() []Route {
	return append(append([]Route{c.Direct()}, c.Exits...), c.Relays...)
}
func (c Catalog) Route(id string) (Route, bool) {
	for _, r := range c.Routes() {
		if r.ID == id {
			return r, true
		}
	}
	return Route{}, false
}
func (c Catalog) Label(id string) string { return named(c.Labels, id) }
func named(values []NamedValue, key string) string {
	for _, v := range values {
		if v.Key == key {
			return v.Value
		}
	}
	return ""
}

func ParseCatalog(config, host, legacy, ingress string) (Catalog, error) {
	c := Catalog{Host: host, Ingress: ingress, raw: config, legacy: legacy}
	var err error
	c.Disabled, err = parseProtocolSwitches(config)
	if err != nil {
		return Catalog{}, err
	}
	protocols := make(map[string]HysteriaConfig)
	generations := make(map[string]string)
	ids := make(map[string]bool)
	exits := make(map[string]Route)
	hosts := make(map[string]bool)
	entryPorts := make(map[netip.AddrPort]bool)
	next := make(map[netip.AddrPort]string)
	for line := range strings.SplitSeq(config, "\n") {
		line = strings.TrimLeftFunc(strings.TrimSuffix(line, "\r"), unicode.IsSpace)
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "#" {
			if len(fields) < 2 {
				continue
			}
			switch fields[1] {
			case "master-exit":
				if len(fields) != 4 || c.Master.ID != "" || !nodeID.MatchString(fields[2]) || fields[2] == "local" || !validHost(fields[3]) || (host != "" && host != fields[3]) {
					return Catalog{}, errors.New("invalid master exit binding")
				}
				c.Master = Route{ID: "direct", ExitID: fields[2], Host: fields[3], Members: "*"}
				continue
			case "generation":
				if len(fields) != 4 || !validRouteID(fields[2]) || !validRouteID(fields[3]) || fields[2] == fields[3] || generations[fields[2]] != "" {
					return Catalog{}, errors.New("invalid route generation")
				}
				generations[fields[2]] = fields[3]
				continue
			case "protocols":
				if (len(fields) != 8 && len(fields) != 4) || (!validRouteID(fields[2]) && fields[2] != "direct") {
					return Catalog{}, errors.New("invalid route protocol metadata")
				}
				plan, err := ParseHysteriaConfig(strings.Join(fields[3:], " "))
				if _, exists := protocols[fields[2]]; err != nil || exists {
					return Catalog{}, errors.New("invalid or duplicate route protocol metadata")
				}
				protocols[fields[2]] = plan
				continue
			case "exit-route":
				if len(fields) != 6 || !validRouteID(fields[2]) || fields[2] == "relay" || ids[fields[2]] || !nodeID.MatchString(fields[3]) || exits[fields[3]].ID != "" || !validHost(fields[4]) || hosts[fields[4]] || !validMembers(fields[5], false) {
					return Catalog{}, errors.New("invalid exit route")
				}
				r := Route{ID: fields[2], ExitID: fields[3], Host: fields[4], Members: fields[5]}
				ids[r.ID], hosts[r.Host] = true, true
				exits[r.ExitID] = r
				c.Exits = append(c.Exits, r)
				continue
			case "label", "node-label", "node-id":
				if len(fields) < 4 {
					return Catalog{}, errors.New("invalid route metadata")
				}
				key := fields[2]
				value := strings.TrimLeft(strings.TrimPrefix(line, "# "+fields[1]+" "+key), " ")
				switch fields[1] {
				case "label":
					if !routeID.MatchString(key) || !validLabel(value) || named(c.Labels, key) != "" {
						return Catalog{}, errors.New("invalid route label")
					}
					c.Labels = append(c.Labels, NamedValue{key, value})
				case "node-label":
					if !nodeLabelKey.MatchString(key) || !validLabel(value) || named(c.NodeLabels, key) != "" {
						return Catalog{}, errors.New("invalid node label")
					}
					c.NodeLabels = append(c.NodeLabels, NamedValue{key, value})
				case "node-id":
					if !nodeCodeKey.MatchString(key) || !validNodeCode(value) || named(c.NodeCodes, key) != "" || slices.ContainsFunc(c.NodeCodes, func(v NamedValue) bool { return v.Value == value }) {
						return Catalog{}, errors.New("invalid node code")
					}
					c.NodeCodes = append(c.NodeCodes, NamedValue{key, value})
				}
				continue
			case "relay-exit":
				if len(fields) < 5 {
					return Catalog{}, errors.New("invalid relay exit route")
				}
			default:
				continue
			}
		}
		r := Route{ExitID: "local", Host: host}
		hops := fields[1:]
		if fields[0] == "#" {
			r.ID, r.ExitID = fields[2], fields[3]
			c.RemoteRelayIDs = append(c.RemoteRelayIDs, r.ID)
			hops = fields[4:]
			if scope, ok := strings.CutPrefix(hops[0], "@"); ok {
				if !validMembers(scope, true) {
					return Catalog{}, errors.New("invalid relay route members")
				}
				r.Members = scope
				hops = hops[1:]
			}
		} else {
			r.ID = fields[0]
		}
		if !validRouteID(r.ID) || ids[r.ID] || len(hops) < 1 || len(hops) > 8 {
			return Catalog{}, errors.New("invalid or duplicate relay route")
		}
		ids[r.ID] = true
		for _, raw := range hops {
			if !strings.Contains(raw, ":") {
				raw += ":443"
			}
			endpoint, err := netip.ParseAddrPort(raw)
			if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 || raw != endpoint.Addr().String()+":"+strconv.Itoa(int(endpoint.Port())) || slices.Contains(r.Hops, endpoint) {
				return Catalog{}, errors.New("invalid relay endpoint or loop")
			}
			if len(r.Hops) == 0 {
				if entryPorts[endpoint] {
					return Catalog{}, errors.New("duplicate route entry")
				}
				entryPorts[endpoint] = true
			} else {
				previous := r.Hops[len(r.Hops)-1]
				if target, ok := next[previous]; ok && target != endpoint.String() {
					return Catalog{}, errors.New("shared relay has different next hops")
				}
				next[previous] = endpoint.String()
			}
			r.Hops = append(r.Hops, endpoint)
		}
		c.Relays = append(c.Relays, r)
	}
	if c.Master.ID != "" {
		if exits[c.Master.ExitID].ID != "" || hosts[c.Master.Host] {
			return Catalog{}, errors.New("master exit overlaps a registered exit")
		}
		exits[c.Master.ExitID] = c.Master
	}
	for i, r := range c.Relays {
		if r.ExitID == "local" && c.Master.ID != "" {
			r.ExitID, r.Host, r.Members = c.Master.ExitID, c.Master.Host, "*"
		}
		if r.ExitID != "local" {
			exit, ok := exits[r.ExitID]
			if !ok {
				return Catalog{}, errors.New("relay route references an unknown exit")
			}
			r.Host = exit.Host
			if r.Members == "" {
				r.Members = exit.Members
			}
			c.Relays[i] = r
		}
		last := r.Hops[len(r.Hops)-1]
		target := "exit:" + r.ExitID
		if old, ok := next[last]; ok && old != target {
			return Catalog{}, errors.New("shared relay has different destinations")
		}
		next[last] = target
	}
	if !ids["relay"] && legacy != "" {
		endpoint, err := netip.ParseAddrPort(legacy + ":443")
		if err != nil || !endpoint.Addr().Is4() || entryPorts[endpoint] || next[endpoint] != "" && next[endpoint] != "exit:"+c.Direct().ExitID {
			return Catalog{}, errors.New("invalid legacy relay")
		}
		c.Relays = append([]Route{{ID: "relay", ExitID: c.Direct().ExitID, Host: c.Direct().Host, Members: c.Direct().Members, Hops: []netip.AddrPort{endpoint}}}, c.Relays...)
	}
	for i, r := range c.Relays {
		if r.ID == "relay" && i > 0 {
			c.Relays = append([]Route{r}, append(c.Relays[:i], c.Relays[i+1:]...)...)
			break
		}
	}
	for _, label := range c.Labels {
		if label.Key != "direct" && label.Key != "relay" && !ids[label.Key] {
			return Catalog{}, errors.New("label references unknown route")
		}
	}
	for id, plan := range protocols {
		if id == "direct" && c.Master.ID != "" {
			c.Master.Protocols = &plan
			continue
		}
		index := slices.IndexFunc(c.Relays, func(route Route) bool { return route.ID == id })
		if index < 0 {
			exitIndex := slices.IndexFunc(c.Exits, func(route Route) bool { return route.ID == id })
			if exitIndex < 0 {
				return Catalog{}, errors.New("protocol metadata requires a managed exit route")
			}
			c.Exits[exitIndex].Protocols = &plan
			continue
		}
		if c.Relays[index].ExitID == "local" {
			return Catalog{}, errors.New("protocol metadata requires a managed exit route")
		}
		entry := c.Relays[index].Hops[0]
		address := netip.AddrPortFrom(entry.Addr(), plan.HysteriaPort)
		if entryPorts[address] {
			return Catalog{}, errors.New("protocol ingress overlaps a configured route entry")
		}
		entryPorts[address] = true
		c.Relays[index].Protocols = &plan
	}
	reserved := make(map[string]bool)
	for id, generation := range generations {
		index := slices.IndexFunc(c.Relays, func(route Route) bool { return route.ID == id })
		if index < 0 || c.Relays[index].Protocols == nil || ids[generation] || reserved[generation] {
			return Catalog{}, errors.New("invalid or duplicate managed route generation")
		}
		c.Relays[index].Generation = generation
		reserved[generation] = true
	}
	c.Names = c.routeNames()
	return c, nil
}

// Route codes are display text, never registration IDs or file names.
func validNodeCode(value string) bool {
	if !utf8.ValidString(value) || value == "" || utf8.RuneCountInString(value) > 12 || strings.TrimSpace(value) != value {
		return false
	}
	visible := false
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.So, r) {
			visible = true
			continue
		}
		if r != ' ' && r != '.' && r != '-' && r != '\u200d' && !unicode.Is(unicode.Sk, r) && !unicode.IsMark(r) {
			return false
		}
	}
	return visible
}

func validRouteID(id string) bool { return routeID.MatchString(id) && id != "direct" && id != "routes" }

// Keep reading historical catalog hosts. New exits require ValidExitHost.
func validHost(host string) bool {
	return len(host) <= 253 && strings.Contains(host, ".") && !strings.Contains(host, "..") && hostName.MatchString(host)
}
func validLabel(value string) bool {
	return value != "" && len(value) <= 192 && strings.IndexFunc(value, unicode.IsControl) == -1
}
func validMembers(value string, star bool) bool {
	if star && value == "*" {
		return true
	}
	seen := map[string]bool{}
	for login := range strings.SplitSeq(value, ",") {
		if !loginPattern.MatchString(login) || seen[login] {
			return false
		}
		seen[login] = true
	}
	return true
}

func (c Catalog) routeNames() map[string]RouteName {
	names := make(map[string]RouteName)
	for _, r := range c.Routes() {
		destination := named(c.NodeCodes, "exit:"+r.ExitID)
		if destination == "" && c.Master.ID != "" && r.ExitID == c.Master.ExitID {
			destination = named(c.NodeCodes, "exit:local")
		}
		if destination == "" {
			destination = named(c.NodeLabels, "exit:"+r.ExitID)
			if destination == "" && c.Master.ID != "" && r.ExitID == c.Master.ExitID {
				destination = named(c.NodeLabels, "exit:local")
			}
			if destination == "" {
				destination = r.Host
			}
			if destination == "" {
				destination = r.ExitID
			}
		}
		parts := make([]string, len(r.Hops))
		for i, hop := range r.Hops {
			parts[i] = named(c.NodeCodes, "relay:"+hop.Addr().String())
			if parts[i] == "" {
				parts[i] = named(c.NodeLabels, "relay:"+hop.Addr().String())
			}
			if parts[i] == "" {
				parts[i] = hop.Addr().String()
			}
		}
		distinguish := make(map[int]bool)
		for _, other := range c.Routes() {
			if other.ID == r.ID || other.ExitID != r.ExitID || len(other.Hops) != len(r.Hops) {
				continue
			}
			same := true
			for i, hop := range r.Hops {
				if hop.Addr() != other.Hops[i].Addr() {
					same = false
					break
				}
			}
			if !same {
				continue
			}
			for i, hop := range r.Hops {
				if hop.Port() != other.Hops[i].Port() {
					distinguish[i] = true
					break
				}
			}
		}
		caption, profile := []string{}, []string{}
		for i, part := range parts {
			p, cap := part, part
			if distinguish[i] {
				port := fmt.Sprint(r.Hops[i].Port())
				p += "-" + port
				cap += ":" + port
			}
			profile = append(profile, p)
			if len(parts) > 4 && i == 1 {
				caption = append(caption, "… +"+fmt.Sprint(len(parts)-2))
			}
			if len(parts) <= 4 || i == 0 || i == len(parts)-1 {
				caption = append(caption, cap)
			}
		}
		if len(parts) == 0 {
			caption = []string{"Direct"}
			profile = []string{"Direct"}
		}
		names[r.ID] = RouteName{Caption: strings.Join(caption, " › ") + " › " + destination, Profile: strings.Join(profile, "-") + "-" + destination}
	}
	return names
}

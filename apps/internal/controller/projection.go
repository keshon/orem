package controller

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/keshon/orem/apps/internal/stackstate"
)

type ExitRoute struct {
	ID              string
	Host            string
	Logins          string
	Relays          []string
	RelayMembers    map[string]string
	DirectProtocols bool
	LogicalIDs      map[string]string
}

func ReadExitRoutes(path string) (map[string]ExitRoute, error) {
	file, err := os.ReadFile(filepath.Join(filepath.Dir(path), "routes.conf"))
	if errors.Is(err, os.ErrNotExist) {
		file, err = os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(path)), "routes.conf"))
	}
	if errors.Is(err, os.ErrNotExist) {
		return map[string]ExitRoute{}, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseExitRoutes(string(file))
}

func ParseExitRoutes(config string) (map[string]ExitRoute, error) {
	catalog, err := stackstate.ParseCatalog(config, "", "", "")
	if err != nil {
		return nil, err
	}
	routes := make(map[string]ExitRoute)
	exits := catalog.Exits
	if catalog.Master.ID != "" {
		exits = append([]stackstate.Route{catalog.Master}, exits...)
	}
	for _, exit := range exits {
		routes[exit.ExitID] = ExitRoute{ID: exit.ID, Host: exit.Host, Logins: exit.Members, RelayMembers: make(map[string]string), DirectProtocols: exit.Protocols != nil}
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

func (route ExitRoute) Project(registry string, relayCapable bool) string {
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

func MasterProjection(catalog stackstate.Catalog) ExitRoute {
	master := ExitRoute{ID: "direct", Host: catalog.Host, Logins: "*", RelayMembers: make(map[string]string), DirectProtocols: true}
	for _, route := range catalog.Relays {
		if route.ExitID == "local" {
			master.Relays = append(master.Relays, route.ID)
			master.RelayMembers[route.ID] = "*"
		}
	}
	return master
}

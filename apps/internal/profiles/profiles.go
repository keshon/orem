// Package profiles renders client profiles from the authoritative route and account catalog.
package profiles

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"github.com/keshon/orem/apps/internal/stackstate"
)

type Profile struct {
	Route    string              `json:"route"`
	Protocol stackstate.Protocol `json:"protocol"`
	Endpoint string              `json:"endpoint"`
	Link     string              `json:"link"`
}

func ForAccount(c stackstate.Catalog, a stackstate.Account, id string) ([]Profile, error) {
	if !a.Enabled() {
		return nil, errors.New("User is disabled: " + a.Name)
	}
	routes := c.Routes()
	if id != "" {
		route, exists := c.Route(id)
		if !exists {
			return nil, errors.New("Unknown route: " + id)
		}
		if !a.Allows(route) {
			return nil, errors.New("Route is not allowed: " + id)
		}
		routes = []stackstate.Route{route}
	}
	out := make([]Profile, 0, len(routes))
	for _, route := range routes {
		if a.Allows(route) {
			endpoint := route.Host + ":443"
			if len(route.Hops) > 0 {
				endpoint = route.Hops[0].String()
			}
			credential, err := a.CredentialFor(route, stackstate.Naive)
			if err != nil {
				return nil, err
			}
			out = append(out, Profile{Route: route.ID, Protocol: stackstate.Naive, Endpoint: endpoint, Link: naiveLink(c, a.Name, credential, route)})
		}
	}
	return out, nil
}

func naiveLink(c stackstate.Catalog, name string, credential stackstate.Credential, r stackstate.Route) string {
	fragment := c.Names[r.ID].Profile
	if fragment == "" {
		if label := c.Label(r.ID); label != "" {
			fragment = encodeLabel(label)
		}
		if len(r.Hops) == 0 && r.ID != "direct" {
			if fragment == "" {
				fragment = r.ID
			}
			fragment += "%20NaiveProxy"
		}
	}
	if fragment == "" {
		fragment = "NaiveProxy-" + name
		switch r.ID {
		case "direct":
		case "relay":
			fragment += "-2hop"
		default:
			fragment += "-via-" + r.ID
		}
	}
	endpoint := r.Host + ":443"
	if len(r.Hops) > 0 {
		endpoint = r.Hops[0].String() + "?sni=" + r.Host
	}
	return fmt.Sprintf("naive+https://%s:%s@%s#%s", credential.Login, credential.Secret, endpoint, fragment)
}

func encodeLabel(label string) string {
	var out strings.Builder
	for i := range len(label) {
		fmt.Fprintf(&out, "%%%02X", label[i])
	}
	return out.String()
}

func Feed(c stackstate.Catalog, accounts []stackstate.Account, token string) ([]Profile, error) {
	for _, a := range accounts {
		if a.Token != "" && a.Status == "enabled" && subtle.ConstantTimeCompare([]byte(a.Token), []byte(token)) == 1 {
			return ForAccount(c, a, "")
		}
	}
	return nil, errors.New("subscription not found")
}

func Links(profiles []Profile) string {
	var out strings.Builder
	for _, profile := range profiles {
		out.WriteString(profile.Link)
		out.WriteByte('\n')
	}
	return out.String()
}

// Package profiles renders client profiles from the authoritative route and account catalog.
package profiles

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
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
			if protocol := stackstate.Hysteria2; route.Protocols != nil && c.Disabled.Enabled(protocol) {
				credential, err := a.CredentialFor(route, protocol)
				if err != nil {
					return nil, err
				}
				out = append(out, protocolProfile(c, route, protocol, credential))
			}
		}
	}
	appearance := Appearance{}
	appearance.Apply(c, out)
	return out, nil
}

func naiveLink(c stackstate.Catalog, name string, credential stackstate.Credential, r stackstate.Route) string {
	fragment := c.Names[r.ID].Profile
	fragment = (&url.URL{Fragment: fragment}).EscapedFragment()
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

func Feed(c stackstate.Catalog, accounts []stackstate.Account, token string) ([]Profile, error) {
	for _, a := range accounts {
		if a.Token != "" && a.Status == "enabled" && subtle.ConstantTimeCompare([]byte(a.Token), []byte(token)) == 1 {
			profiles, err := ForAccount(c, a, "")
			if err != nil {
				return nil, err
			}
			return profiles, nil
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

func protocolProfile(c stackstate.Catalog, r stackstate.Route, protocol stackstate.Protocol, credential stackstate.Credential) Profile {
	p := r.Protocols
	query := url.Values{"sni": {r.Host}}
	port := p.HysteriaPort
	name := "Hysteria 2"
	label := r.ID
	if code := c.Names[r.ID].Caption; code != "" {
		label = code
	}
	host := r.Host
	if len(r.Hops) > 0 {
		host = r.Hops[0].Addr().String()
	}
	endpoint := net.JoinHostPort(host, strconv.Itoa(int(port)))
	link := url.URL{Scheme: string(protocol), User: url.User(credential.Secret), Host: endpoint, RawQuery: query.Encode(), Fragment: label + " " + name}
	return Profile{Route: r.ID, Protocol: protocol, Endpoint: endpoint, Link: link.String()}
}

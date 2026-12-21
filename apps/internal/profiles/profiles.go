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
			if route.Protocols != nil {
				for _, protocol := range []stackstate.Protocol{stackstate.VLESS, stackstate.Trojan, stackstate.Hysteria2} {
					if !c.Disabled.Enabled(protocol) {
						continue
					}
					credential, err := a.CredentialFor(route, protocol)
					if err != nil {
						return nil, err
					}
					out = append(out, protocolProfile(c, route, protocol, credential))
				}
			}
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
			profiles, err := ForAccount(c, a, "")
			if err != nil {
				return nil, err
			}
			for i := range profiles {
				profile := &profiles[i]
				route, _ := c.Route(profile.Route)
				name := subscriptionPath(c, route)
				protocol := "Naive"
				switch profile.Protocol {
				case stackstate.VLESS:
					protocol = "VLESS"
				case stackstate.Trojan:
					protocol = "Trojan"
				case stackstate.Hysteria2:
					protocol = "Hysteria2"
				}
				link, _, _ := strings.Cut(profile.Link, "#")
				fragment := url.URL{Fragment: protocol + "--" + name}
				profile.Link = link + "#" + fragment.EscapedFragment()
			}
			return profiles, nil
		}
	}
	return nil, errors.New("subscription not found")
}

func subscriptionPath(c stackstate.Catalog, route stackstate.Route) string {
	if name := c.Names[route.ID].Profile; name != "" {
		if len(route.Hops) == 0 {
			return strings.TrimPrefix(name, "Direct-")
		}
		return name
	}
	codes := make(map[string]string, len(c.NodeCodes))
	for _, value := range c.NodeCodes {
		codes[value.Key] = value.Value
	}
	parts := make([]string, 0, len(route.Hops)+1)
	for _, hop := range route.Hops {
		part := codes["relay:"+hop.Addr().String()]
		if part == "" {
			part = hop.String()
		}
		parts = append(parts, part)
	}
	destination := codes["exit:"+route.ExitID]
	if destination == "" && c.Master.ID != "" && route.ExitID == c.Master.ExitID {
		destination = codes["exit:local"]
	}
	if destination == "" {
		destination = route.ExitID
	}
	return strings.Join(append(parts, destination), "-")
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
	port := p.RealityPort
	name := "REALITY"
	switch protocol {
	case stackstate.VLESS:
		query.Set("security", "reality")
		query.Set("type", "tcp")
		query.Set("encryption", "none")
		query.Set("flow", "xtls-rprx-vision")
		query.Set("fp", "chrome")
		query.Set("pbk", p.RealityPublic)
		query.Set("sid", p.ShortID)
	case stackstate.Trojan:
		name = "Trojan"
		port = p.TrojanPort
		query.Set("security", "tls")
		query.Set("type", "tcp")
	case stackstate.Hysteria2:
		name = "Hysteria 2"
		port = p.HysteriaPort
	}
	label := c.Label(r.ID)
	if label == "" {
		label = r.ID
	}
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

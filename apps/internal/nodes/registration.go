// Package nodes defines the installation contract shared by Setup and node agents.
package nodes

import (
	"encoding/hex"
	"errors"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type Registration struct {
	ID          string `json:"id"`
	PolicyURL   string `json:"policyURL"`
	Token       string `json:"token"`
	PublicKey   string `json:"publicKey"`
	FirstPort   uint16 `json:"firstPort,omitempty"`
	LastPort    uint16 `json:"lastPort,omitempty"`
	GatewayPort uint16 `json:"gatewayPort,omitempty"`
	StateDir    string `json:"stateDir,omitempty"`
}

func ValidID(id string) bool { return identifier.MatchString(id) && id != "local" && id != "direct" }

func (r Registration) Ports() string {
	if r.FirstPort == 0 {
		return ""
	}
	ports := make([]string, 0, int(r.LastPort)-int(r.FirstPort)+1)
	for port := int(r.FirstPort); port <= int(r.LastPort); port++ {
		ports = append(ports, strconv.Itoa(port))
	}
	return strings.Join(ports, ",")
}

func (r Registration) Validate() error {
	endpoint, err := url.Parse(r.PolicyURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "/exit-policy/"+r.ID || !ValidID(r.ID) {
		return errors.New("invalid node registration URL or ID")
	}
	token, tokenErr := hex.DecodeString(r.Token)
	key, keyErr := hex.DecodeString(r.PublicKey)
	if tokenErr != nil || keyErr != nil || len(token) != 32 || len(key) != 32 {
		return errors.New("invalid node credentials")
	}
	if r.FirstPort != 0 || r.LastPort != 0 {
		if r.FirstPort < 1024 || r.LastPort < r.FirstPort || int(r.LastPort)-int(r.FirstPort) >= 32 {
			return errors.New("invalid managed listener range")
		}
	}
	if r.StateDir != "" && (!path.IsAbs(r.StateDir) || path.Clean(r.StateDir) != r.StateDir) {
		return errors.New("state directory must be an absolute, clean path")
	}
	if r.GatewayPort != 0 && (r.GatewayPort < 1024 || r.StateDir == "" || !path.IsAbs(r.StateDir)) {
		return errors.New("exit registration requires its existing policy state directory and gateway port")
	}
	if r.GatewayPort != 0 && r.FirstPort != 0 && r.GatewayPort >= r.FirstPort && r.GatewayPort <= r.LastPort {
		return errors.New("gateway and relay TCP ports overlap")
	}
	if r.FirstPort == 0 && r.GatewayPort == 0 {
		return errors.New("select at least one node capability")
	}
	return nil
}

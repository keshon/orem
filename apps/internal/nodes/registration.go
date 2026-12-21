// Package nodes defines the installation contract shared by Setup and node agents.
package nodes

import (
	"encoding/hex"
	"errors"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type Registration struct {
	ID                string     `json:"id"`
	PolicyURL         string     `json:"policyURL"`
	Token             string     `json:"token"`
	PublicKey         string     `json:"publicKey"`
	FirstPort         uint16     `json:"firstPort,omitempty"`
	LastPort          uint16     `json:"lastPort,omitempty"`
	GatewayPort       uint16     `json:"gatewayPort,omitempty"`
	StateDir          string     `json:"stateDir,omitempty"`
	ExitHost          string     `json:"exitHost,omitempty"`
	TLSDir            string     `json:"tlsDir,omitempty"`
	Ingress           string     `json:"ingress,omitempty"`
	WebUpstream       string     `json:"webUpstream,omitempty"`
	LegacyRoot        string     `json:"legacyRoot,omitempty"`
	GatewayName       string     `json:"gatewayName,omitempty"`
	PublicGateway     netip.Addr `json:"publicGateway,omitempty"`
	UpgradeRepository string     `json:"upgradeRepository,omitempty"`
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
	if r.UpgradeRepository != "" && !nodepolicy.ValidRepository(r.UpgradeRepository) {
		return errors.New("invalid node upgrade repository")
	}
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
	if r.GatewayPort != 0 && (r.GatewayPort < 1024 || r.ExitHost == "" && r.StateDir == "") {
		return errors.New("exit registration requires a hostname or existing policy state directory and gateway port")
	}
	if r.Ingress != "" && (r.Ingress != "traefik" || r.ExitHost == "") {
		return errors.New("invalid exit ingress mode")
	}
	if r.LegacyRoot != "" {
		if r.WebUpstream == "" || r.ExitHost == "" || !path.IsAbs(r.LegacyRoot) || path.Clean(r.LegacyRoot) != r.LegacyRoot || !ValidHost(r.GatewayName) || !r.PublicGateway.Is4() || r.PublicGateway.IsUnspecified() || r.PublicGateway.IsMulticast() {
			return errors.New("legacy master import requires a local stack directory, gateway identity, public address and web frontend")
		}
	} else if r.GatewayName != "" || r.PublicGateway.IsValid() {
		return errors.New("legacy gateway settings require a legacy master import")
	}
	if r.WebUpstream != "" {
		upstream, err := url.Parse(r.WebUpstream)
		if err != nil || r.ExitHost == "" || upstream.Hostname() == "" || upstream.Scheme != "https" || upstream.User != nil || upstream.Path != "" || upstream.RawQuery != "" || upstream.Fragment != "" || upstream.Hostname() == r.ExitHost || strings.ContainsAny(r.WebUpstream, "\r\n\t\"{}") {
			return errors.New("web upstream must be a distinct HTTPS frontend")
		}
	}
	if r.ExitHost != "" {
		if r.GatewayPort == 0 || !ValidHost(r.ExitHost) {
			return errors.New("invalid managed exit hostname")
		}
		ports := []uint16{1080, 8081, 8082, 9444, 9445, 9446}
		if r.Ingress == "traefik" {
			ports = append(ports, 28480, 28443)
		}
		for _, port := range ports {
			if r.GatewayPort == port || r.FirstPort != 0 && port >= r.FirstPort && port <= r.LastPort {
				return errors.New("exit engine and managed listener ports overlap")
			}
		}
	}
	if r.TLSDir != "" && (r.ExitHost == "" || !path.IsAbs(r.TLSDir) || path.Clean(r.TLSDir) != r.TLSDir || strings.ContainsAny(r.TLSDir, "\r\n\t\"{}")) {
		return errors.New("invalid exit TLS directory")
	}
	if r.GatewayPort != 0 && r.FirstPort != 0 && r.GatewayPort >= r.FirstPort && r.GatewayPort <= r.LastPort {
		return errors.New("gateway and relay TCP ports overlap")
	}
	if r.FirstPort == 0 && r.GatewayPort == 0 {
		return errors.New("select at least one node capability")
	}
	return nil
}

// ValidHost accepts a DNS hostname suitable for Caddy and public subscriptions.
func ValidHost(host string) bool {
	if len(host) > 253 || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Package registration defines the installation contract shared by Setup and node agents.
package registration

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

var identifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

type Config struct {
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
	GatewayName       string     `json:"gatewayName,omitempty"`
	PublicGateway     netip.Addr `json:"publicGateway,omitempty"`
	UpgradeRepository string     `json:"upgradeRepository,omitempty"`
}

func ValidID(id string) bool { return identifier.MatchString(id) && id != "local" && id != "direct" }

func (r Config) Ports() string {
	if r.FirstPort == 0 {
		return ""
	}
	ports := make([]string, 0, int(r.LastPort)-int(r.FirstPort)+1)
	for port := int(r.FirstPort); port <= int(r.LastPort); port++ {
		ports = append(ports, strconv.Itoa(port))
	}
	return strings.Join(ports, ",")
}

func (r Config) Validate() error {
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
	if r.GatewayName != "" || r.PublicGateway.IsValid() {
		if r.WebUpstream == "" || r.ExitHost == "" || !stackstate.ValidExitHost(r.GatewayName) || !r.PublicGateway.Is4() || r.PublicGateway.IsUnspecified() || r.PublicGateway.IsMulticast() {
			return errors.New("pinned gateway requires a certificate name, public address and web frontend")
		}
	}
	if err := r.ValidateWebUpstream(); err != nil {
		return err
	}
	if r.ExitHost != "" {
		if r.GatewayPort == 0 || !stackstate.ValidExitHost(r.ExitHost) {
			return errors.New("invalid managed exit hostname")
		}
		ports := []uint16{1080, 8081, 8082, 9444, 9446}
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

// ValidateWebUpstream accepts a distinct HTTPS origin or a local HTTP web server.
func (r Config) ValidateWebUpstream() error {
	if r.WebUpstream == "" {
		return nil
	}
	u, err := url.Parse(r.WebUpstream)
	if err != nil || r.ExitHost == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.ForceQuery || u.RawQuery != "" || strings.ContainsAny(r.WebUpstream, "#\r\n\t\"{}") || strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), r.ExitHost) {
		return errors.New("enter an origin URL without a path, credentials, query or fragment; use a different address from the exit hostname")
	}
	if u.Scheme == "https" {
		return nil
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") || err != nil || port < 1024 {
		return errors.New("use HTTPS or HTTP on 127.0.0.1 or [::1] with a port from 1024 to 65535")
	}
	switch port {
	case 1080, 8081, 8082, 9444, 9446, 28480, 28443:
		return errors.New("choose a website port outside OREM's reserved ports")
	}
	if port == uint64(r.GatewayPort) || r.FirstPort != 0 && port >= uint64(r.FirstPort) && port <= uint64(r.LastPort) {
		return errors.New("the website port overlaps a node listener")
	}
	return nil
}

// CheckIdentity prevents a pinned gateway from creating a new issuer or
// silently replacing its peer store when a state mount is missing.
func (r Config) CheckIdentity() error {
	if r.GatewayName == "" {
		return nil
	}
	for _, name := range []string{"peers", "pki/signer.pem", "pki/gateway.pem", "pki/gateway.key", "pki/ca.pem"} {
		info, err := os.Stat(filepath.Join(r.StateDir, "exit", name))
		if err != nil || (name == "peers" && !info.IsDir()) || (name != "peers" && (!info.Mode().IsRegular() || info.Size() == 0)) {
			return errors.New("restore existing gateway state before starting: " + name)
		}
	}
	return nil
}

package nodepolicy

import "net/netip"

const MTLSCapability = "route-mtls-v1"
const TCPPeerCapability = "tcp-peer-filter-v1"

type StreamService uint8

const StreamNaive StreamService = 1

func (s StreamService) Valid() bool { return s == StreamNaive }

// Forward identifies one opaque protocol listener and its adjacent private peer.
type Forward struct {
	Route   string         `json:"route"`
	Bind    netip.AddrPort `json:"bind"`
	Target  netip.AddrPort `json:"target"`
	UDP     bool           `json:"udp,omitempty"`
	Service StreamService  `json:"service,omitempty"`
}

// Engine identifies a route-specific set of private protocol inbounds.
type Engine struct {
	Route string     `json:"route"`
	Bind  netip.Addr `json:"bind,omitempty"`

	CredentialRoute string `json:"credentialRoute,omitempty"`
	// Decode retired listeners to reject an incompatible active policy.
	RealityPort  uint16 `json:"realityPort,omitempty"`
	TrojanPort   uint16 `json:"trojanPort,omitempty"`
	HysteriaPort uint16 `json:"hysteriaPort"`
}

// Enabled reports whether this plan owns any protocol listeners.
func (e Engine) Enabled() bool { return e.HysteriaPort != 0 }

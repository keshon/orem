package nodepolicy

import "net/netip"

const MTLSCapability = "route-mtls-v1"
const TCPPeerCapability = "tcp-peer-filter-v1"

type StreamService uint8

const (
	StreamNaive StreamService = iota + 1
	StreamReality
	StreamTrojan
)

func (s StreamService) Valid() bool { return s >= StreamNaive && s <= StreamTrojan }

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
	// LoopbackTCP changes only TCP inbounds; Hysteria keeps the route bind.
	LoopbackTCP     bool   `json:"streamTCP,omitempty"`
	CredentialRoute string `json:"credentialRoute,omitempty"`
	RealityPort     uint16 `json:"realityPort"`
	TrojanPort      uint16 `json:"trojanPort"`
	HysteriaPort    uint16 `json:"hysteriaPort"`
	RealityPrivate  string `json:"realityPrivate"`
	ShortID         string `json:"shortId"`
}

// Enabled reports whether this plan owns any protocol listeners.
func (e Engine) Enabled() bool { return e.RealityPort != 0 || e.TrojanPort != 0 || e.HysteriaPort != 0 }

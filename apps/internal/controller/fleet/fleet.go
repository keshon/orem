// Package fleet owns registered nodes and sequential upgrade state.
package fleet

import (
	"net/netip"
	"slices"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type Record struct {
	Node                 *Node `json:"node,omitempty"`
	TokenHash            string
	Logins               []string
	Applied              uint64
	Published            uint64
	RelayPort            uint16
	RelayVersion         uint64
	RelayControl         string
	Relay                *nodepolicy.RelayConfig
	PublishedUpstream    string
	AppliedUpstream      string
	PublishedPreparation string
	PreparedFor          string
	PreparationExpires   time.Time
	ListenerPorts        string
	ListenerExit         string
	PublishedListener    string
	MultiListener        bool
	Protocols            bool              `json:"protocols,omitempty"`
	MTLSGenerations      map[string]string `json:"streamRoutes,omitempty"`
	SupportsMTLS         bool              `json:"streams,omitempty"`
	ProtocolSwitches     bool              `json:"protocolSwitches,omitempty"`
	SoftwareVersion      string            `json:"softwareVersion,omitempty"`
	UpgradeCapable       bool              `json:"upgradeCapable,omitempty"`
	UpgradeRepository    string            `json:"upgradeRepository,omitempty"`
	ListenerExits        map[uint16]string
	PublishedListeners   map[uint16]string
}

func (r Record) IsExit() bool { return r.Relay == nil || r.Node != nil && len(r.Logins) > 0 }

type Node struct {
	Address           netip.Addr `json:"address"`
	PrivateAddress    netip.Addr `json:"privateAddress"`
	LinkPort          uint16     `json:"linkPort"`
	PublicKey         string     `json:"publicKey,omitempty"`
	InvitationHash    string     `json:"invitationHash,omitempty"`
	InvitationExpires time.Time  `json:"invitationExpires,omitempty"`
	ExitHost          string     `json:"exitHost,omitempty"`
	ExitStateDir      string     `json:"exitStateDir,omitempty"`
	ExitTLSDir        string     `json:"exitTLSDir,omitempty"`
	Ingress           string     `json:"ingress,omitempty"`
	WebUpstream       string     `json:"webUpstream,omitempty"`
	// Preserve the original value for B rollbacks. Never resolve this path.
	RollbackRoot string `json:"legacyRoot,omitempty"`
	GatewayName  string `json:"gatewayName,omitempty"`
	GatewayPort  uint16 `json:"gatewayPort,omitempty"`
	FirstPort    uint16 `json:"firstPort,omitempty"`
	LastPort     uint16 `json:"lastPort,omitempty"`
}

func (r Record) ListenerAt(port uint16) (*nodepolicy.RelayListenerPlan, string) {
	if primary := r.Relay.Listener; primary != nil && primary.Port == port {
		return primary, r.ListenerExit
	}
	for i := range r.Relay.Listeners {
		if r.Relay.Listeners[i].Port == port {
			return &r.Relay.Listeners[i], r.ListenerExits[port]
		}
	}
	return nil, ""
}

func (r Record) ListenerAvailable(route string) bool {
	plans := r.Relay.ListenerPlans()
	if !r.MultiListener && len(plans) > 0 {
		return false
	}
	return !slices.ContainsFunc(plans, func(plan nodepolicy.RelayListenerPlan) bool {
		return plan.Route == route
	})
}

func (r *Record) AddListener(plan nodepolicy.RelayListenerPlan, exitID string) {
	if !r.MultiListener {
		r.Relay.Listener, r.ListenerExit = &plan, exitID
		return
	}
	if r.ListenerExits == nil {
		r.ListenerExits = make(map[uint16]string)
	}
	r.ListenerExits[plan.Port] = exitID
	r.Relay.Listeners = append(r.Relay.Listeners, plan)
}

func (r *Record) ClearListener(port uint16) {
	if listener, _ := r.ListenerAt(port); listener != nil {
		delete(r.MTLSGenerations, listener.Route)
	}
	if primary := r.Relay.Listener; primary != nil && primary.Port == port {
		r.Relay.Listener, r.ListenerExit = nil, ""
		return
	}
	r.Relay.Listeners = slices.DeleteFunc(r.Relay.Listeners, func(plan nodepolicy.RelayListenerPlan) bool {
		return plan.Port == port
	})
	delete(r.ListenerExits, port)
}

func ListenerApplied(record Record, listener *nodepolicy.RelayListenerPlan) bool {
	if listener == nil || record.Published == 0 || record.Applied != record.Published {
		return false
	}
	if primary := record.Relay.Listener; primary != nil && primary.Port == listener.Port {
		return record.PublishedListener == listener.Identity.ID
	}
	return record.PublishedListeners[listener.Port] == listener.Identity.ID
}

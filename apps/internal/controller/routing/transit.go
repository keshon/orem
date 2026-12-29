package routing

import (
	"net/netip"

	"github.com/keshon/orem/apps/internal/controller/fleet"
)

type Transit struct {
	Node         string
	Endpoint     netip.AddrPort
	Record       fleet.Record
	Target, Bind string
}

// PlanTransits fills each relay's downstream target and returns the entry target.
// A nil address map selects public mTLS endpoints.
func PlanTransits(hops []Transit, gateway string, private map[string]netip.Addr) string {
	next := gateway
	for i := len(hops) - 1; i >= 0; i-- {
		hop := &hops[i]
		hop.Target, hop.Bind = next, ""
		next = hop.Endpoint.String()
		if private != nil {
			addr := private[hop.Node]
			hop.Bind = addr.String()
			next = netip.AddrPortFrom(addr, hop.Endpoint.Port()).String()
		}
	}
	return next
}

func (h Transit) Applied(route, exit string) bool {
	plan, id := h.Record.ListenerAt(h.Endpoint.Port())
	return plan != nil && plan.Route == route && plan.Port == h.Endpoint.Port() && id == exit && plan.ForwardTo == h.Target && plan.Bind == h.Bind && fleet.ListenerApplied(h.Record, plan)
}

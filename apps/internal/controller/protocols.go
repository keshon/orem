package controller

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type ProtocolPath struct {
	Route    string                          `json:"route"`
	Replaces string                          `json:"replaces,omitempty"`
	Exit     string                          `json:"exit"`
	Nodes    []string                        `json:"nodes"`
	Hops     []netip.AddrPort                `json:"hops"`
	Engine   nodepolicy.Engine               `json:"engine"`
	Forwards map[string][]nodepolicy.Forward `json:"forwards"`
	Public   stackstate.ProtocolProfiles     `json:"public"`
}

type ProtocolReservation struct {
	ID, StableID, Replaces string
	Nodes                  []string
	Hops                   []netip.AddrPort
}

type ProtocolNode struct {
	Address, PrivateAddress                    netip.Addr
	FirstPort, LastPort, GatewayPort, LinkPort uint16
	ExitHost                                   string
	Listeners                                  []nodepolicy.RelayListenerPlan
	OccupiedPorts                              []uint16
}

// ActiveEngine derives the current listeners without changing the saved reservation.
func (p ProtocolPath) ActiveEngine(disabled stackstate.DisabledProtocols) nodepolicy.Engine {
	engine := p.Engine
	if !disabled.Enabled(stackstate.Hysteria2) {
		engine.HysteriaPort = 0
	}
	return engine
}

func (p ProtocolPath) ActiveForwards(id string, disabled stackstate.DisabledProtocols) []nodepolicy.Forward {
	if !disabled.Enabled(stackstate.Hysteria2) {
		return nil
	}
	return p.Forwards[id]
}

// PlanProtocols derives a route's engine and TCP/UDP listeners from the reserved ports and node capabilities.
func PlanProtocols(reservation ProtocolReservation, capabilities map[string]ProtocolNode, paths map[string]ProtocolPath) (ProtocolPath, error) {
	route, nodes, hops := reservation.ID, reservation.Nodes, reservation.Hops
	if len(nodes) != len(hops)+1 {
		return ProtocolPath{}, errors.New("protocol route requires a managed exit")
	}
	exit := nodes[len(nodes)-1]
	exitRecord, ok := capabilities[exit]
	if !ok || exitRecord.ExitHost == "" {
		return ProtocolPath{}, errors.New("a native managed exit is required for all protocols")
	}
	used := make(map[string]map[uint16]bool)
	for _, id := range nodes {
		used[id] = make(map[uint16]bool)
		record, ok := capabilities[id]
		if !ok {
			return ProtocolPath{}, errors.New("upgrade all nodes to the protocol-capable agent")
		}
		for _, plan := range record.Listeners {
			if plan.Route == route {
				continue
			}
			used[id][plan.Port] = true
		}
		used[id][record.GatewayPort] = true
		used[id][record.LinkPort] = true
		for _, port := range record.OccupiedPorts {
			used[id][port] = true
		}
	}
	for _, path := range paths {
		for i, hop := range path.Hops {
			if i >= len(path.Nodes) {
				return ProtocolPath{}, errors.New("invalid saved protocol path")
			}
			if ports := used[path.Nodes[i]]; ports != nil {
				ports[hop.Port()] = true
			}
		}
		if ports := used[path.Exit]; ports != nil {
			ports[path.Engine.HysteriaPort] = true
		}
		for id, forwards := range path.Forwards {
			if ports := used[id]; ports != nil {
				for _, f := range forwards {
					ports[f.Bind.Port()] = true
				}
			}
		}
	}
	for i, hop := range hops {
		if used[nodes[i]][hop.Port()] {
			return ProtocolPath{}, fmt.Errorf("node %s already reserves port %d", nodes[i], hop.Port())
		}
		used[nodes[i]][hop.Port()] = true
	}
	pick := func(id string, first, last uint16) (uint16, error) {
		for n := int(first); n <= int(last); n++ {
			port := uint16(n)
			if !used[id][port] {
				used[id][port] = true
				return port, nil
			}
		}
		return 0, fmt.Errorf("node %s requires one additional free UDP port", id)
	}

	port, err := pick(exit, 30000, 30999)
	if err != nil {
		return ProtocolPath{}, err
	}
	path := ProtocolPath{Route: route, Replaces: reservation.Replaces, Exit: exit, Nodes: slices.Clone(nodes), Hops: slices.Clone(hops), Forwards: make(map[string][]nodepolicy.Forward), Engine: nodepolicy.Engine{Route: route, CredentialRoute: reservation.StableID, HysteriaPort: port}}
	if len(hops) == 0 {
		path.Engine.Bind = exitRecord.Address
		path.Public.HysteriaPort = port
	}
	next := netip.AddrPortFrom(exitRecord.PrivateAddress, port)
	for i := len(hops) - 1; i >= 0; i-- {
		id := nodes[i]
		record := capabilities[id]
		first, last := record.FirstPort, record.LastPort
		if first == 0 {
			return ProtocolPath{}, fmt.Errorf("node %s has no listener ports", id)
		}
		rp, err := pick(id, first, last)
		if err != nil {
			return ProtocolPath{}, err
		}
		bind := record.PrivateAddress
		if i == 0 {
			bind = hops[0].Addr()
		}
		listener := netip.AddrPortFrom(bind, rp)
		path.Forwards[id] = []nodepolicy.Forward{{Route: route, Bind: listener, Target: next, UDP: true}}
		next = listener
		if i == 0 {
			path.Public.HysteriaPort = rp
		}
	}
	return path, nil
}

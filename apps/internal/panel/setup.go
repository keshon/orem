package panel

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/keshon/orem/apps/internal/stackstate"
)

type setupRoute struct {
	ID         string                       `json:"id"`
	Hops       []string                     `json:"hops"`
	ExitID     string                       `json:"exitId"`
	Host       string                       `json:"host,omitempty"`
	Protocols  *stackstate.ProtocolProfiles `json:"protocols,omitempty"`
	Generation string                       `json:"generation,omitempty"`
}

type stackTopology struct {
	Exit                  string                          `json:"exit"`
	Relay                 string                          `json:"relay"`
	Ingress               string                          `json:"ingress"`
	Direct                *setupRoute                     `json:"direct,omitempty"`
	Routes                []setupRoute                    `json:"routes"`
	Labels                map[string]string               `json:"labels,omitempty"`
	NodeLabels            map[string]string               `json:"nodeLabels,omitempty"`
	NodeIDs               map[string]string               `json:"nodeIDs,omitempty"`
	CodedRoutes           map[string]stackstate.RouteName `json:"codedRoutes,omitempty"`
	Enrollment            *relayEnrollment                `json:"enrollment,omitempty"`
	Nodes                 []setupNode                     `json:"nodes"`
	NodeRegistration      bool                            `json:"nodeRegistration"`
	NodeStatusUnavailable bool                            `json:"nodeStatusUnavailable,omitempty"`
	Health                map[string]routeHealth          `json:"health,omitempty"`
	Revision              string                          `json:"revision"`
	DisabledProtocols     []stackstate.Protocol           `json:"disabledProtocols"`
	ProtocolPending       []string                        `json:"protocolPending,omitempty"`
	ProtocolUpgrade       []string                        `json:"protocolUpgrade,omitempty"`
}

type setupNode struct {
	ID              string      `json:"id"`
	Name            string      `json:"name"`
	Role            string      `json:"role"`
	Address         string      `json:"address,omitempty"`
	Policy          *exitStatus `json:"policy,omitempty"`
	MasterCandidate bool        `json:"masterCandidate,omitempty"`
}

func (t stackTopology) nodes(exits []exitStatus) []setupNode {
	nodes := map[string]setupNode{
		"device": {ID: "device", Name: "Device", Role: "client"},
	}
	if t.Direct == nil {
		nodes["exit:local"] = setupNode{ID: "exit:local", Name: "Stack exit", Role: "exit", Address: t.Exit + ":443"}
	}
	for _, status := range exits {
		id := "exit:" + status.ID
		if status.ID != "local" && (status.Exit || status.Relay == nil) {
			nodes[id] = setupNode{ID: id, Name: status.ID, Role: "exit", Policy: &status, MasterCandidate: t.Direct == nil && status.ExitHost == t.Exit && status.Protocols}
		}
	}
	routes := t.Routes
	if t.Direct != nil {
		routes = append([]setupRoute{*t.Direct}, routes...)
	}
	for _, route := range routes {
		if route.Host != "" {
			id := "exit:" + route.ExitID
			node := nodes[id]
			node.ID, node.Name, node.Role, node.Address = id, route.ExitID, "exit", route.Host+":443"
			nodes[id] = node
		}
		for _, address := range route.Hops {
			id := "relay:" + address
			nodes[id] = setupNode{ID: id, Name: "Relay", Role: "relay", Address: address}
		}
	}
	for _, status := range exits {
		if status.Relay == nil {
			continue
		}
		if status.Relay.Address != "" {
			port, _, _ := strings.Cut(status.ListenerPorts, ",")
			if port == "" {
				port = "0"
			}
			address := status.Relay.Address + ":" + port
			id := "relay:" + address
			nodes[id] = setupNode{ID: id, Name: status.ID, Role: "relay", Address: address, Policy: &status}
			continue
		}
		index := slices.IndexFunc(t.Routes, func(route setupRoute) bool {
			return route.ID == status.Relay.Route && len(route.Hops) > 0
		})
		if index < 0 {
			continue
		}
		id := "relay:" + t.Routes[index].Hops[0]
		node := nodes[id]
		node.Policy = &status
		nodes[id] = node
	}

	list := make([]setupNode, 0, len(nodes))
	for _, node := range nodes {
		if t.Direct != nil && node.ID == "exit:"+t.Direct.ExitID && t.NodeLabels[node.ID] == "" && t.NodeLabels["exit:local"] != "" {
			node.Name = t.NodeLabels["exit:local"]
		}
		if name := t.NodeLabels[node.ID]; name != "" {
			node.Name = name
		}
		if node.Role == "relay" {
			host := node.ID[:strings.LastIndexByte(node.ID, ':')]
			if name := t.NodeLabels[host]; name != "" {
				node.Name = name
			} else if t.NodeLabels[node.ID] == "" {
				// Older catalogs stored the server name on one listener.
				key := host + ":443"
				if t.NodeLabels[key] == "" {
					key = ""
					for candidate := range t.NodeLabels {
						if strings.HasPrefix(candidate, host+":") && (key == "" || candidate < key) {
							key = candidate
						}
					}
				}
				if name := t.NodeLabels[key]; name != "" {
					node.Name = name
				}
			}
		}
		list = append(list, node)
	}
	slices.SortFunc(list, func(a, b setupNode) int { return strings.Compare(a.ID, b.ID) })
	return list
}

func (p *panel) readTopology(ctx context.Context) (stackTopology, error) {
	err := ctx.Err()
	if err != nil {
		return stackTopology{}, err
	}
	catalog, err := stackstate.ReadCatalog(p.root)
	if err != nil {
		return stackTopology{}, err
	}
	routes := make([]setupRoute, 0, len(catalog.Relays)+len(catalog.Exits))
	relay := ""
	for _, r := range catalog.Relays {
		hops := make([]string, 0, len(r.Hops))
		for _, hop := range r.Hops {
			hops = append(hops, hop.String())
		}
		host := r.Host
		if r.ExitID == "local" {
			host = ""
		}
		routes = append(routes, setupRoute{ID: r.ID, Hops: hops, ExitID: r.ExitID, Host: host, Protocols: r.Protocols, Generation: r.Generation})
		if r.ID == "relay" {
			relay = r.Hops[0].Addr().String()
		}
	}
	for _, r := range catalog.Exits {
		routes = append(routes, setupRoute{ID: r.ID, Hops: []string{}, ExitID: r.ExitID, Host: r.Host, Protocols: r.Protocols})
	}
	labels := make(map[string]string)
	nodeLabels := make(map[string]string)
	nodeIDs := make(map[string]string)
	for id, name := range catalog.Names {
		labels[id] = name.Caption
	}
	for _, v := range catalog.NodeLabels {
		nodeLabels[v.Key] = v.Value
	}
	for _, v := range catalog.NodeCodes {
		nodeIDs[v.Key] = v.Value
	}
	var direct *setupRoute
	if catalog.Master.ID != "" {
		r := catalog.Direct()
		direct = &setupRoute{ID: r.ID, Hops: []string{}, ExitID: r.ExitID, Host: r.Host, Protocols: r.Protocols}
		if nodeIDs["exit:"+r.ExitID] == "" {
			nodeIDs["exit:"+r.ExitID] = nodeIDs["exit:local"]
			// The copied alias must not look like a second server with the same code.
			delete(nodeIDs, "exit:local")
		}
	}
	return stackTopology{Direct: direct, Exit: catalog.Host, Relay: relay, Ingress: catalog.Ingress, Routes: routes, Labels: labels, NodeLabels: nodeLabels, NodeIDs: nodeIDs, CodedRoutes: catalog.Names, Enrollment: p.enrollment, Revision: fmt.Sprintf("%x", sha256.Sum256([]byte(catalog.Topology()))), DisabledProtocols: catalog.Disabled.List()}, nil
}

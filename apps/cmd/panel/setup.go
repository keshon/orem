package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
)

type setupRoute struct {
	ID     string   `json:"id"`
	Hops   []string `json:"hops"`
	ExitID string   `json:"exitId"`
	Host   string   `json:"host,omitempty"`
}

type codedRouteName struct {
	Caption string `json:"caption"`
	Profile string `json:"profile"`
}

type stackTopology struct {
	Exit                  string                    `json:"exit"`
	Relay                 string                    `json:"relay"`
	Ingress               string                    `json:"ingress"`
	Routes                []setupRoute              `json:"routes"`
	Labels                map[string]string         `json:"labels,omitempty"`
	NodeLabels            map[string]string         `json:"nodeLabels,omitempty"`
	NodeIDs               map[string]string         `json:"nodeIDs,omitempty"`
	CodedRoutes           map[string]codedRouteName `json:"codedRoutes,omitempty"`
	Enrollment            *relayEnrollment          `json:"enrollment,omitempty"`
	Nodes                 []setupNode               `json:"nodes"`
	NodeRegistration      bool                      `json:"nodeRegistration"`
	NodeStatusUnavailable bool                      `json:"nodeStatusUnavailable,omitempty"`
	Revision              string                    `json:"-"`
}

type setupNode struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	Role    string      `json:"role"`
	Address string      `json:"address,omitempty"`
	Policy  *exitStatus `json:"policy,omitempty"`
}

func (t stackTopology) nodes(exits []exitStatus) []setupNode {
	nodes := map[string]setupNode{
		"device":     {ID: "device", Name: "Device", Role: "client"},
		"exit:local": {ID: "exit:local", Name: "Stack exit", Role: "exit", Address: t.Exit + ":443"},
	}
	for _, status := range exits {
		id := "exit:" + status.ID
		if status.ID != "local" && (status.Exit || status.Relay == nil) {
			nodes[id] = setupNode{ID: id, Name: status.ID, Role: "exit", Policy: &status}
		}
	}
	for _, route := range t.Routes {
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
		if name := t.NodeLabels[node.ID]; name != "" {
			node.Name = name
		}
		list = append(list, node)
	}
	slices.SortFunc(list, func(a, b setupNode) int { return strings.Compare(a.ID, b.ID) })
	return list
}

func (p *panel) readTopology(ctx context.Context) (stackTopology, error) {
	output, err := p.ctlCommand(ctx, "topology").Output()
	if err != nil {
		return stackTopology{}, err
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	fields := strings.Split(lines[0], "\t")
	if len(fields) != 3 {
		return stackTopology{}, errors.New("unexpected stack configuration")
	}

	routes := make([]setupRoute, 0, len(lines)-1)
	labels := make(map[string]string)
	nodeLabels := make(map[string]string)
	nodeIDs := make(map[string]string)
	codedRoutes := make(map[string]codedRouteName)
	relayExits := make(map[string][2]string)
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "@relay-exit\t") {
			record := strings.Split(line, "\t")
			if len(record) != 4 {
				return stackTopology{}, errors.New("unexpected relay exit")
			}
			relayExits[record[1]] = [2]string{record[2], record[3]}
			continue
		}
		if strings.HasPrefix(line, "@exit-route\t") {
			record := strings.Split(line, "\t")
			if len(record) != 4 {
				return stackTopology{}, errors.New("unexpected exit route")
			}
			routes = append(routes, setupRoute{ID: record[1], Hops: []string{}, ExitID: record[2], Host: record[3]})
			continue
		}
		if strings.HasPrefix(line, "@node-id\t") {
			record := strings.Split(line, "\t")
			if len(record) != 3 {
				return stackTopology{}, errors.New("unexpected short node ID")
			}
			nodeIDs[record[1]] = record[2]
			continue
		}
		if strings.HasPrefix(line, "@coded-route\t") {
			record := strings.Split(line, "\t")
			if len(record) != 4 {
				return stackTopology{}, errors.New("unexpected generated route name")
			}
			codedRoutes[record[1]] = codedRouteName{Caption: record[2], Profile: record[3]}
			continue
		}
		if strings.HasPrefix(line, "@node-label\t") {
			record := strings.SplitN(line, "\t", 3)
			if len(record) != 3 {
				return stackTopology{}, errors.New("unexpected node label")
			}
			nodeLabels[record[1]] = record[2]
			continue
		}
		if strings.HasPrefix(line, "@label\t") {
			record := strings.SplitN(line, "\t", 3)
			if len(record) != 3 {
				return stackTopology{}, errors.New("unexpected route label")
			}
			labels[record[1]] = record[2]
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			return stackTopology{}, errors.New("unexpected route configuration")
		}
		routes = append(routes, setupRoute{ID: parts[0], Hops: parts[1:], ExitID: "local"})
	}
	for i := range routes {
		if target, ok := relayExits[routes[i].ID]; ok {
			routes[i].ExitID, routes[i].Host = target[0], target[1]
		}
	}

	return stackTopology{
		Exit: fields[0], Relay: fields[1], Ingress: fields[2],
		Routes: routes, Labels: labels, NodeLabels: nodeLabels, NodeIDs: nodeIDs, CodedRoutes: codedRoutes, Enrollment: p.enrollment,
		Revision: fmt.Sprintf("%x", sha256.Sum256(output)),
	}, nil
}

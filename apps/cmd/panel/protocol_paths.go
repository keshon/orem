package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/keshon/orem/apps/internal/controller"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type protocolPath struct {
	Route    string                          `json:"route"`
	Replaces string                          `json:"replaces,omitempty"`
	Exit     string                          `json:"exit"`
	Nodes    []string                        `json:"nodes"`
	Hops     []netip.AddrPort                `json:"hops"`
	Forwards map[string][]nodepolicy.Forward `json:"forwards"`
	Engine   nodepolicy.Engine               `json:"engine"`
	Public   stackstate.ProtocolProfiles     `json:"public"`
}

func (p *exitPolicies) protocolPaths() (map[string]protocolPath, error) {
	paths := make(map[string]protocolPath)
	raw, err := os.ReadFile(filepath.Join(p.dir, "protocol-paths.json"))
	if errors.Is(err, os.ErrNotExist) {
		return paths, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &paths)
	if paths == nil {
		paths = make(map[string]protocolPath)
	}
	return paths, err
}

func (p *exitPolicies) saveProtocolPaths(paths map[string]protocolPath) error {
	raw, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(p.dir, "protocol-paths.json"), raw)
}

// reserveProtocols owns private engine ports and public relay listeners for this path.
// A retry reuses its keys and all previously reserved sockets.
type protocolReservation struct {
	ID, StableID, Replaces string
	Nodes                  []string
	Hops                   []netip.AddrPort
}

func (p *exitPolicies) reserveProtocols(reservation protocolReservation, prepare bool) (protocolPath, error) {
	route, nodes, hops := reservation.ID, reservation.Nodes, reservation.Hops
	p.mu.Lock()
	defer p.mu.Unlock()
	paths, err := p.protocolPaths()
	if err != nil {
		return protocolPath{}, err
	}
	if previous, ok := paths[route]; ok {
		if !slices.Equal(previous.Nodes, nodes) || !slices.Equal(previous.Hops, hops) || previous.Engine.CredentialRoute != reservation.StableID || previous.Replaces != reservation.Replaces {
			return protocolPath{}, errors.New("protocol route already reserved for another path")
		}
		return previous, nil
	}
	if !prepare {
		return protocolPath{}, errors.New("prepare protocol listeners first")
	}
	if len(nodes) != len(hops)+1 {
		return protocolPath{}, errors.New("protocol route requires a managed exit")
	}
	exit := nodes[len(nodes)-1]
	exitRecord, err := p.load(exit)
	if err != nil || exitRecord.Node == nil || exitRecord.Node.ExitHost == "" || !exitRecord.Protocols {
		return protocolPath{}, errors.New("a native managed exit is required for all protocols")
	}
	used := make(map[string]map[uint16]bool)
	for _, id := range nodes {
		used[id] = make(map[uint16]bool)
		record, err := p.load(id)
		if err != nil || record.Node == nil || !record.Protocols {
			return protocolPath{}, errors.New("upgrade all nodes to the protocol-capable agent")
		}
		if record.Relay != nil {
			for _, plan := range record.Relay.ListenerPlans() {
				if plan.Route == route {
					continue
				}
				used[id][plan.Port] = true
			}
		}
		used[id][record.Node.GatewayPort] = true
		used[id][record.Node.LinkPort] = true
	}
	for _, path := range paths {
		for i, hop := range path.Hops {
			if i >= len(path.Nodes) {
				return protocolPath{}, errors.New("invalid saved protocol path")
			}
			if ports := used[path.Nodes[i]]; ports != nil {
				ports[hop.Port()] = true
			}
		}
		if ports := used[path.Exit]; ports != nil {
			ports[path.Engine.RealityPort] = true
			ports[path.Engine.TrojanPort] = true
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
			return protocolPath{}, fmt.Errorf("node %s already reserves port %d", nodes[i], hop.Port())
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
		return 0, fmt.Errorf("node %s requires two additional free listener ports", id)
	}
	reality, err := pick(exit, 30000, 30999)
	if err != nil {
		return protocolPath{}, err
	}
	trojan, err := pick(exit, 30000, 30999)
	if err != nil {
		return protocolPath{}, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return protocolPath{}, err
	}
	var short [8]byte
	if _, err = rand.Read(short[:]); err != nil {
		return protocolPath{}, err
	}
	path := protocolPath{Route: route, Replaces: reservation.Replaces, Exit: exit, Nodes: slices.Clone(nodes), Hops: slices.Clone(hops), Forwards: make(map[string][]nodepolicy.Forward), Engine: nodepolicy.Engine{Route: route, CredentialRoute: reservation.StableID, RealityPort: reality, TrojanPort: trojan, HysteriaPort: reality, RealityPrivate: base64.RawURLEncoding.EncodeToString(key.Bytes()), ShortID: hex.EncodeToString(short[:])}}
	if len(hops) == 0 {
		path.Engine.Bind = exitRecord.Node.Address
		path.Public = stackstate.ProtocolProfiles{RealityPort: reality, TrojanPort: trojan, HysteriaPort: reality, RealityPublic: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), ShortID: path.Engine.ShortID}
	}
	nextReality := netip.AddrPortFrom(exitRecord.Node.PrivateAddress, reality)
	nextTrojan := netip.AddrPortFrom(exitRecord.Node.PrivateAddress, trojan)
	for i := len(hops) - 1; i >= 0; i-- {
		id := nodes[i]
		record, err := p.load(id)
		if err != nil {
			return protocolPath{}, err
		}
		first, last := record.Node.FirstPort, record.Node.LastPort
		if first == 0 {
			return protocolPath{}, fmt.Errorf("node %s has no listener ports", id)
		}
		rp, err := pick(id, first, last)
		if err != nil {
			return protocolPath{}, err
		}
		tp, err := pick(id, first, last)
		if err != nil {
			return protocolPath{}, err
		}
		bind := record.Node.PrivateAddress
		if i == 0 {
			bind = hops[0].Addr()
		}
		rb, tb := netip.AddrPortFrom(bind, rp), netip.AddrPortFrom(bind, tp)
		path.Forwards[id] = []nodepolicy.Forward{{Route: route, Bind: rb, Target: nextReality}, {Route: route, Bind: tb, Target: nextTrojan}, {Route: route, Bind: rb, Target: nextReality, UDP: true}}
		nextReality, nextTrojan = rb, tb
		if i == 0 {
			path.Public = stackstate.ProtocolProfiles{RealityPort: rp, TrojanPort: tp, HysteriaPort: rp, RealityPublic: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), ShortID: path.Engine.ShortID}
		}
	}
	paths[route] = path
	return path, p.saveProtocolPaths(paths)
}

func (p *exitPolicies) protocolPolicy(id string) ([]nodepolicy.Forward, []nodepolicy.Engine, error) {
	paths, err := p.protocolPaths()
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	for route := range paths {
		ids = append(ids, route)
	}
	slices.Sort(ids)
	var forwards []nodepolicy.Forward
	var engines []nodepolicy.Engine
	for _, route := range ids {
		path := paths[route]
		forwards = append(forwards, path.Forwards[id]...)
		if path.Exit == id {
			engines = append(engines, path.Engine)
		}
	}
	return forwards, engines, nil
}

func (p *exitPolicies) waitProtocols(ctx context.Context, path protocolPath) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pending := ""
		p.mu.Lock()
		for index, id := range path.Nodes {
			record, err := p.load(id)
			saved, readErr := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			if err != nil || readErr != nil || record.Applied != saved.Version || !p.online(id) || id == path.Exit && !slices.Contains(saved.Engines, path.Engine) || id != path.Exit && !containsForwards(saved.Forwards, path.Forwards[id]) {
				pending = id
				break
			}
			if id != path.Exit {
				if record.Relay == nil {
					pending = id
					break
				}
				listener, _ := record.listenerAt(path.Hops[index].Port())
				if listener == nil || listener.Route != path.Route || !listenerApplied(record, listener) {
					pending = id
					break
				}
			}
		}
		p.mu.Unlock()
		if pending == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("node %s has not applied the protocol listeners", pending)
		case <-ticker.C:
		}
	}
}

func containsForwards(have, want []nodepolicy.Forward) bool {
	for _, f := range want {
		if !slices.Contains(have, f) {
			return false
		}
	}
	return true
}

func (p *exitPolicies) removeProtocols(route string) error {
	paths, err := p.protocolPaths()
	if err != nil {
		return err
	}
	if _, ok := paths[route]; !ok {
		return nil
	}
	delete(paths, route)
	return p.saveProtocolPaths(paths)
}

func (p *exitPolicies) protocolPortReserved(node string, port uint16, route string) bool {
	paths, err := p.protocolPaths()
	if err != nil {
		return true
	}
	for _, path := range paths {
		if path.Route != route {
			for i, hop := range path.Hops {
				if i >= len(path.Nodes) {
					return true
				}
				if path.Nodes[i] == node && hop.Port() == port {
					return true
				}
			}
		}
		for _, plan := range path.Forwards[node] {
			if plan.Bind.Port() == port {
				return true
			}
		}
	}
	return false
}

func protocolArgs(p stackstate.ProtocolProfiles) []string {
	return []string{strconv.Itoa(int(p.RealityPort)), strconv.Itoa(int(p.TrojanPort)), strconv.Itoa(int(p.HysteriaPort)), p.RealityPublic, p.ShortID}
}

// cleanupPublishedReplacements uses the catalog as the commit record, so a
// controller restart after publication also retires the superseded generation.
// The policy lock must be held by the caller.
func (p *exitPolicies) cleanupPublishedReplacements() error {
	paths, err := p.protocolPaths()
	if err != nil {
		return err
	}
	var pending []protocolPath
	for _, path := range paths {
		if path.Replaces != "" {
			pending = append(pending, path)
		}
	}
	if len(pending) == 0 {
		return nil
	}
	routes, err := controller.ReadExitRoutes(p.registry)
	if err != nil {
		return err
	}
	for _, path := range pending {
		if routes[path.Exit].LogicalIDs[path.Route] != path.Engine.CredentialRoute {
			continue
		}
		if old, exists := paths[path.Replaces]; exists {
			err = p.retireProtocolPath(old)
			if err != nil {
				return err
			}
		}
		paths, err = p.protocolPaths()
		if err != nil {
			return err
		}
		path.Replaces = ""
		paths[path.Route] = path
		err = p.saveProtocolPaths(paths)
		if err != nil {
			return err
		}
	}
	return nil
}

// Retire the desired resources before requesting removal of the remote issuer key.
// A retry after a partial write can safely use the same path reservation.
func (p *exitPolicies) retireProtocolPath(path protocolPath) error {
	if len(path.Hops) > 0 {
		err := p.recordRetirement(path.Route, path.Exit)
		if err != nil {
			return err
		}
	}
	for _, id := range path.Nodes {
		record, err := p.load(id)
		if err != nil {
			return err
		}
		if record.Relay == nil {
			continue
		}
		changed := false
		for _, listener := range record.Relay.ListenerPlans() {
			if listener.Route == path.Route {
				record.clearListener(listener.Port)
				changed = true
			}
		}
		if !changed {
			continue
		}
		raw, err := json.Marshal(record)
		if err != nil {
			return err
		}
		err = nodepolicy.WritePrivate(p.registration(id), raw)
		if err != nil {
			return err
		}
	}
	return p.removeLinks(path.Route)
}

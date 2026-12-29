package panel

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
	"github.com/keshon/orem/apps/internal/wireguard"
)

func (p *policyService) linkRoutes() (map[string][]string, error) {
	routes := make(map[string][]string)
	raw, err := os.ReadFile(filepath.Join(p.dir, "links.json"))
	if errors.Is(err, os.ErrNotExist) {
		return routes, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &routes)
	if routes == nil {
		routes = make(map[string][]string)
	}
	return routes, err
}

func (p *policyService) saveLinks(routes map[string][]string) error {
	data, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(p.dir, "links.json"), data)
}

// linksFor compiles the union of adjacent peers required by current route plans.
// Calls are serialized by the policy lock.
func (p *policyService) linksFor(id string, record fleet.Record) (*nodepolicy.LinkConfig, error) {
	routes, err := p.linkRoutes()
	if err != nil {
		return nil, err
	}
	protocols, err := routing.LoadPaths(p.dir)
	if err != nil {
		return nil, err
	}
	disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
	if err != nil {
		return nil, err
	}
	peers := make(map[string]bool)
	for route, path := range routes {
		if p.mtlsDownstreamReady(route, path) && p.mtlsApplied(path[0], route) {
			protocol, exists := protocols[route]
			if !exists || protocol.Engine.HysteriaPort == 0 || !disabled.Enabled(stackstate.Hysteria2) {
				continue
			}
		}
		index := slices.Index(path, id)
		if index < 0 {
			continue
		}
		if index > 0 {
			peers[path[index-1]] = true
		}
		if index+1 < len(path) {
			peers[path[index+1]] = true
		}
	}
	config := &nodepolicy.LinkConfig{Address: record.Node.PrivateAddress, Port: record.Node.LinkPort}
	for peer := range peers {
		other, err := fleet.Load(p.dir, peer)
		if err != nil || other.Node == nil || !wireguard.ValidKey(other.Node.PublicKey) {
			return nil, errors.New("private peer identity unavailable")
		}
		config.Peers = append(config.Peers, nodepolicy.LinkPeer{Node: peer, Address: other.Node.PrivateAddress, Endpoint: netip.AddrPortFrom(other.Node.Address, other.Node.LinkPort), PublicKey: other.Node.PublicKey})
	}
	slices.SortFunc(config.Peers, func(a, b nodepolicy.LinkPeer) int { return strings.Compare(a.Node, b.Node) })
	return config, wireguard.Validate(*config)
}

// privatePath returns private addresses for a fully enrolled route. Legacy routes
// retain their existing transport. A mixed new/legacy path cannot bypass the mesh.
func (p *policyService) privatePath(route string, path []string, prepare bool) (map[string]netip.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	addresses := make(map[string]netip.Addr)
	seen := make(map[string]bool)
	for _, id := range path {
		if seen[id] {
			return nil, errors.New("a route cannot visit the same node twice")
		}
		seen[id] = true
		if id == "local" {
			continue
		}
		record, err := fleet.Load(p.dir, id)
		if err != nil {
			return nil, err
		}
		if record.Node == nil {
			continue
		}
		if !p.online(id) || !wireguard.ValidKey(record.Node.PublicKey) {
			return nil, fmt.Errorf("node %s has not enrolled its private identity", id)
		}
		addresses[id] = record.Node.PrivateAddress
	}
	if len(addresses) == 0 {
		return nil, nil
	}
	if len(addresses) != len(path) {
		return nil, errors.New("all nodes on a private route must support private links")
	}
	routes, err := p.linkRoutes()
	if err != nil {
		return nil, err
	}
	if previous, exists := routes[route]; exists {
		if !slices.Equal(previous, path) {
			return nil, errors.New("private route is already reserved for a different path")
		}
		return addresses, nil
	}
	if !prepare {
		return nil, errors.New("prepare private links first")
	}
	routes[route] = slices.Clone(path)
	return addresses, p.saveLinks(routes)
}

// waitNodePlans waits for signed configuration, not for a WireGuard handshake.
func (p *policyService) waitNodePlans(ctx context.Context, path []string) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pending := ""
		p.mu.Lock()
		for _, id := range path {
			record, err := fleet.Load(p.dir, id)
			if err != nil || record.Node == nil {
				pending = id
				break
			}
			desired, err := p.linksFor(id, record)
			saved, readErr := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
			if err != nil || readErr != nil || !nodepolicy.EqualLinks(desired, saved.Links) || record.Applied != saved.Version || !p.online(id) {
				pending = id
				break
			}
		}
		p.mu.Unlock()
		if pending == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("node %s has not applied its route resources", pending)
		case <-ticker.C:
		}
	}
}

// removeLinks runs under the policy lock after route listeners are retired.
func (p *policyService) removeLinks(route string) error {
	if err := p.removeProtocols(route); err != nil {
		return err
	}
	routes, err := p.linkRoutes()
	if err != nil {
		return err
	}
	if _, ok := routes[route]; !ok {
		return nil
	}
	delete(routes, route)
	return p.saveLinks(routes)
}

// enrollNode binds the invitation to the agent's locally generated key and
// bearer hash. Repeating the same redemption is safe after a lost response.

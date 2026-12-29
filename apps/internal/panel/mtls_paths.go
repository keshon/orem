package panel

import (
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

// supportsMTLS keeps mixed-version paths on their existing transport until every
// participant understands the authenticated service selector.
func (p *policyService) supportsMTLS(path []string) bool {
	if len(path) < 2 {
		return false
	}
	for _, id := range path {
		record, err := fleet.Load(p.dir, id)
		if err != nil || record.Node == nil || !record.SupportsMTLS {
			return false
		}
	}
	return true
}

// mtlsDownstreamReady switches the entry only after the downstream transit listeners
// have applied their public TCP endpoints. A blocked candidate keeps the old path.
func (p *policyService) mtlsDownstreamReady(route string, path []string) bool {
	if !p.supportsMTLS(path) {
		return false
	}
	for _, id := range path[1 : len(path)-1] {
		if !p.mtlsApplied(id, route) {
			return false
		}
	}
	return true
}

func (p *policyService) mtlsApplied(id, route string) bool {
	record, err := fleet.Load(p.dir, id)
	if err != nil || record.Relay == nil {
		return false
	}
	generation := record.MTLSGenerations[route]
	if generation == "" {
		return false
	}
	for _, listener := range record.Relay.ListenerPlans() {
		if listener.Route == route {
			return listener.Identity.ID == generation
		}
	}
	return false
}

func (p *policyService) acknowledgeMTLS(id string, record *fleet.Record, ack uint64) bool {
	if ack == 0 || ack != record.Published || len(p.key) != ed25519.PrivateKeySize {
		return false
	}
	policy, err := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
	if err != nil || policy.Version != ack || policy.Relay == nil {
		return false
	}
	changed := false
	for _, listener := range policy.Relay.ListenerPlans() {
		if !listener.MTLS || listener.Identity.ID == "" || record.MTLSGenerations[listener.Route] == listener.Identity.ID {
			continue
		}
		if record.MTLSGenerations == nil {
			record.MTLSGenerations = make(map[string]string)
		}
		record.MTLSGenerations[listener.Route] = listener.Identity.ID
		changed = true
	}
	return changed
}

// mtlsRelayPlan derives TCP endpoints without rewriting the saved reservations,
// enrollment generations or client-facing listener ports.
func (p *policyService) mtlsRelayPlan(id string, config *nodepolicy.RelayConfig) (*nodepolicy.RelayConfig, error) {
	paths, err := p.linkRoutes()
	if err != nil {
		return nil, err
	}
	next := *config
	next.Listener = nil
	next.Listeners = slices.Clone(config.ListenerPlans())
	for i := range next.Listeners {
		plan := &next.Listeners[i]
		path := paths[plan.Route]
		index := slices.Index(path, id)
		if index < 0 || index+1 >= len(path) || !p.supportsMTLS(path) {
			continue
		}
		ready := true
		for _, downstream := range path[index+1 : len(path)-1] {
			if !p.mtlsApplied(downstream, plan.Route) {
				ready = false
				break
			}
		}
		if !ready {
			continue
		}
		downstream, err := fleet.Load(p.dir, path[index+1])
		if err != nil {
			return nil, err
		}
		target := plan.Identity.Gateway
		if index > 0 {
			target = plan.ForwardTo
			previous, err := fleet.Load(p.dir, path[index-1])
			if err != nil {
				return nil, err
			}
			plan.Peer, plan.PrivatePeer = previous.Node.Address, previous.Node.PrivateAddress
		}
		_, port, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		target = net.JoinHostPort(downstream.Node.Address.String(), port)
		if index == 0 {
			plan.Identity.Gateway = target
		} else {
			if !p.mtlsApplied(path[0], plan.Route) && plan.ForwardTo != target {
				plan.LegacyForwardTo = plan.ForwardTo
			}
			plan.ForwardTo, plan.Bind = target, ""
		}
		plan.MTLS = true
	}
	return &next, nil
}

// tcpNeighbors includes staged paths and the saved catalog, independently of
// WireGuard peers or Hysteria's enabled state. Call under the policy lock.
func (p *policyService) tcpNeighbors(id string) ([]netip.Addr, error) {
	paths, err := p.linkRoutes()
	if err != nil {
		return nil, err
	}
	var peers []netip.Addr
	for _, path := range paths {
		if len(path) < 2 || path[len(path)-1] != id {
			continue
		}
		previous, err := fleet.Load(p.dir, path[len(path)-2])
		if err != nil {
			return nil, err
		}
		if previous.Node == nil {
			return nil, errors.New("TCP neighbor has no managed identity")
		}
		peers = append(peers, previous.Node.Address, previous.Node.PrivateAddress)
	}
	// Catalog routes also cover imported legacy paths while their native plans
	// are being adopted. No remote address is accepted from a connection header.
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(p.registry), "routes.conf"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Only topology is needed here. The controller's policy hostname can differ
	// from the adopted master site's hostname.
	catalog, err := stackstate.ParseCatalog(string(raw), "", "", "")
	if err != nil {
		return nil, err
	}
	record, err := fleet.Load(p.dir, id)
	if err != nil {
		return nil, err
	}
	adopted := record.Node != nil && record.Node.GatewayName != ""
	for _, route := range catalog.Relays {
		if (route.ExitID == id || adopted && route.ExitID == "local") && len(route.Hops) > 0 {
			peers = append(peers, route.Hops[len(route.Hops)-1].Addr())
		}
	}
	peers = slices.DeleteFunc(peers, func(peer netip.Addr) bool { return !peer.Is4() || peer.IsUnspecified() || peer.IsMulticast() })
	slices.SortFunc(peers, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(peers), nil
}

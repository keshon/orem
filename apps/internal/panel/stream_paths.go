package panel

import (
	"crypto/ed25519"
	"net"
	"path/filepath"
	"slices"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// streamCapable keeps mixed-version paths on their existing transport until every
// participant understands the authenticated service selector.
func (p *exitPolicies) streamCapable(path []string) bool {
	if len(path) < 2 {
		return false
	}
	for _, id := range path {
		record, err := p.load(id)
		if err != nil || record.Node == nil || !record.Streams {
			return false
		}
	}
	return true
}

// streamPath switches the entry only after the downstream transit listeners
// have applied their public TCP endpoints. A blocked candidate keeps the old path.
func (p *exitPolicies) streamPath(route string, path []string) bool {
	if !p.streamCapable(path) {
		return false
	}
	for _, id := range path[1 : len(path)-1] {
		if !p.streamApplied(id, route) {
			return false
		}
	}
	return true
}

func (p *exitPolicies) streamApplied(id, route string) bool {
	if len(p.key) != ed25519.PrivateKeySize {
		return false
	}
	record, err := p.load(id)
	if err != nil || record.Applied == 0 || record.Applied != record.Published {
		return false
	}
	policy, err := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
	if err != nil || policy.Version != record.Applied || policy.Relay == nil {
		return false
	}
	for _, listener := range policy.Relay.ListenerPlans() {
		if listener.Route == route {
			return listener.Streams
		}
	}
	return false
}

// streamRelay derives TCP endpoints without rewriting the saved reservations,
// enrollment generations or client-facing listener ports.
func (p *exitPolicies) streamRelay(id string, config *nodepolicy.RelayConfig) (*nodepolicy.RelayConfig, error) {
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
		if index < 0 || index+1 >= len(path) || !p.streamCapable(path) {
			continue
		}
		ready := true
		for _, downstream := range path[index+1 : len(path)-1] {
			if !p.streamApplied(downstream, plan.Route) {
				ready = false
				break
			}
		}
		if !ready {
			continue
		}
		downstream, err := p.load(path[index+1])
		if err != nil {
			return nil, err
		}
		target := plan.Identity.Gateway
		if index > 0 {
			target = plan.ForwardTo
			previous, err := p.load(path[index-1])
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
			plan.ForwardTo, plan.Bind = target, ""
		}
		plan.Streams = true
	}
	return &next, nil
}

package relay

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/agent"
	"github.com/keshon/orem/apps/internal/links"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
)

type nodeRuntime struct {
	source      nodepolicy.Source
	relay       relayRuntime
	links       *links.Device
	activeLinks *nodepolicy.LinkConfig
	startExit   func(context.Context, netip.Addr, nodepolicy.Snapshot) error
	forwards    map[nodepolicy.Forward]*forwardSocket
}

func RunNode(ctx context.Context, source nodepolicy.Source, allowedPorts string, interval time.Duration, startExit func(context.Context, netip.Addr, nodepolicy.Snapshot) error) error {
	device, err := links.Open(ctx, source.Dir, source.Node)
	if err != nil {
		return err
	}
	source.Token, err = nodes.Enroll(ctx, source.URL, source.Token, source.Dir, device.PublicKey)
	if err != nil {
		return err
	}
	entries, err := managedListeners(allowedPorts, make(chan struct{}, 256))
	if err != nil {
		return err
	}
	defer entries.close()
	target := new(atomic.Pointer[string])
	target.Store(new(string))
	source.Unified = true
	source.RelayRoute = source.Node
	source.LinkKey = device.PublicKey
	source.ListenerPorts = entries.advertisedPorts()
	source.MultiListener = true
	runtime := &nodeRuntime{source: source, links: device, startExit: startExit, relay: relayRuntime{source: source, target: target, entries: entries}}
	defer func() {
		for _, socket := range runtime.forwards {
			socket.close()
		}
	}()
	agent.Run(ctx, source, runtime, interval)
	return nil
}

func (r *nodeRuntime) Restore(ctx context.Context) (uint64, error) {
	saved, err := nodepolicy.ReadVerified(activePolicyPath(r.source), r.source.Node, r.source.Key)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if saved.Links == nil {
		return 0, errors.New("saved node policy has no private links")
	}
	err = r.links.Apply(ctx, *saved.Links)
	if err != nil {
		return 0, err
	}
	r.activeLinks = saved.Links
	_, err = nodepolicy.Restore(r.source.Dir, r.source.Node, r.source.Key)
	if err != nil {
		return 0, err
	}
	if r.startExit != nil {
		err = r.startExit(ctx, saved.Links.Address, saved)
		if err != nil {
			return 0, err
		}
	}
	if err := r.reconcileForwards(ctx, saved.Forwards); err != nil {
		return 0, err
	}
	if saved.Relay != nil {
		return r.relay.Restore(ctx)
	}
	return saved.Version, nil
}

func (r *nodeRuntime) Apply(ctx context.Context, candidate nodepolicy.Candidate, applied uint64) error {
	next, err := r.source.Install(candidate)
	if err != nil {
		return err
	}
	if next.Version <= applied {
		if r.startExit != nil && len(next.Engines) > 0 {
			return r.startExit(ctx, next.Links.Address, next)
		}
		return nil
	}
	if next.Links == nil {
		return errors.New("node policy has no private links")
	}
	if !nodepolicy.EqualLinks(r.activeLinks, next.Links) {
		err = r.links.Apply(ctx, *next.Links)
		if err != nil {
			return err
		}
		r.activeLinks = next.Links
	}
	if r.startExit != nil {
		err = r.startExit(ctx, next.Links.Address, next)
		if err != nil {
			return err
		}
	}
	if err := r.reconcileForwards(ctx, next.Forwards); err != nil {
		return err
	}
	if next.Relay != nil {
		return r.relay.applySnapshot(ctx, next)
	}
	r.relay.entries.close()
	return saveAppliedRelayPolicy(filepath.Join(r.source.Dir, "node-policy.json"), activePolicyPath(r.source))
}

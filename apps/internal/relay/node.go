package relay

import (
	"context"
	"errors"
	"net/netip"
	"os"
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
	err = nodepolicy.WriteRegistry(r.source.Dir, saved)
	if err != nil {
		return 0, err
	}
	var failures error
	if r.startExit != nil {
		failures = r.startExit(ctx, saved.Links.Address, saved)
	}
	failures = errors.Join(failures, r.reconcileForwards(ctx, saved))
	if saved.Relay != nil {
		_, err = r.relay.Restore(ctx)
		failures = errors.Join(failures, err)
	} else {
		r.relay.entries.close()
	}
	if failures != nil {
		return 0, failures
	}
	return saved.Version, nil
}

func (r *nodeRuntime) Apply(ctx context.Context, candidate nodepolicy.Candidate, applied uint64) (err error) {
	next, err := r.source.Install(candidate)
	if err != nil {
		return err
	}
	if next.Version <= applied {
		return nil
	}
	if next.Links == nil {
		return errors.New("node policy has no private links")
	}
	// An unsuccessful candidate must not remain the running configuration.
	defer func() {
		if err != nil {
			version, recoveryErr := r.Restore(ctx)
			if version == 0 && recoveryErr == nil {
				// There is no committed policy on a fresh node. Retire any
				// candidate listeners and engines before retrying enrollment.
				r.relay.entries.close()
				if r.startExit != nil && r.activeLinks != nil {
					recoveryErr = r.startExit(ctx, r.activeLinks.Address, nodepolicy.Snapshot{})
				}
				recoveryErr = errors.Join(recoveryErr, r.reconcileForwards(ctx, nodepolicy.Snapshot{}))
			}
			err = errors.Join(err, recoveryErr)
		}
	}()
	if !nodepolicy.EqualLinks(r.activeLinks, next.Links) {
		err = r.links.Apply(ctx, *next.Links)
		if err != nil {
			return err
		}
		r.activeLinks = next.Links
	}
	var entries map[uint16]*managedEntry
	if next.Relay != nil {
		if !relayPolicyMatchesMode(next.Relay, true) {
			return errors.New("signed policy does not match the node relay mode")
		}
		entries, err = r.relay.entries.stage(ctx, next.Relay, r.source.Dir, r.relay.httpsCA, true)
		if err != nil {
			return err
		}
		defer func() {
			if err != nil {
				r.relay.entries.closeStaged(entries)
			}
		}()
	}
	if r.startExit != nil {
		err = r.startExit(ctx, next.Links.Address, next)
		if err != nil {
			return err
		}
	}
	err = r.reconcileForwards(ctx, next)
	if err != nil {
		return err
	}
	err = r.source.Commit(candidate)
	if err != nil {
		return err
	}
	r.relay.entries.activate(entries)
	return nodepolicy.WriteRegistry(r.source.Dir, next)
}

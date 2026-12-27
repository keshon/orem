package relay

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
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
	exit        ExitRuntime
	forwards    map[forwardKey]*forwardSocket
}

// ExitRuntime stages candidate engines and retires old engines at publication.
type ExitRuntime interface {
	Prepare(context.Context, netip.Addr, nodepolicy.Snapshot) error
	Reconcile(context.Context, netip.Addr, nodepolicy.Snapshot) error
	Commit(nodepolicy.Snapshot)
}

func RunNode(ctx context.Context, source nodepolicy.Source, allowedPorts string, interval time.Duration, exit ExitRuntime) error {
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
	source.OccupiedPorts = occupiedPorts
	runtime := &nodeRuntime{source: source, links: device, exit: exit, relay: relayRuntime{source: source, target: target, entries: entries}}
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
	if saved.Links == nil && !saved.OptionalLinks {
		return 0, errors.New("saved node policy has no private links")
	}
	var failures error
	failures = r.applyLinks(ctx, saved)
	if failures == nil {
		r.activeLinks = saved.Links
	} else if saved.OptionalLinks {
		// Keep the committed TCP resources available while UDP links are repaired.
		saved = tcpResources(saved)
	}
	err = nodepolicy.WriteRegistry(r.source.Dir, saved)
	if err != nil {
		return 0, err
	}
	if r.exit != nil {
		failures = errors.Join(failures, r.exit.Reconcile(ctx, linkAddress(saved.Links), saved))
	}
	if saved.Relay != nil {
		_, err = r.relay.Restore(ctx)
		failures = errors.Join(failures, err)
	} else {
		r.relay.entries.close()
	}
	failures = errors.Join(failures, r.reconcileForwards(ctx, saved))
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
	if next.Links == nil && !next.OptionalLinks {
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
				if r.exit != nil && r.activeLinks != nil {
					recoveryErr = r.exit.Reconcile(ctx, r.activeLinks.Address, nodepolicy.Snapshot{})
				}
				recoveryErr = errors.Join(recoveryErr, r.reconcileForwards(ctx, nodepolicy.Snapshot{}))
			}
			err = errors.Join(err, recoveryErr)
		}
	}()
	if !nodepolicy.EqualLinks(r.activeLinks, next.Links) {
		err = r.applyLinks(ctx, next)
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
	forwards, err := r.stageForwards(next)
	if err != nil {
		r.discardForwards(forwards)
		return err
	}
	defer func() {
		if err != nil {
			r.discardForwards(forwards)
		}
	}()
	if r.exit != nil {
		err = r.exit.Prepare(ctx, linkAddress(next.Links), next)
		if err != nil {
			return err
		}
	}
	err = r.source.Commit(candidate)
	if err != nil {
		return err
	}
	r.relay.entries.activate(entries)
	r.activateForwards(ctx, forwards)
	if r.exit != nil {
		r.exit.Commit(next)
	}
	return nodepolicy.WriteRegistry(r.source.Dir, next)
}

func linkAddress(config *nodepolicy.LinkConfig) netip.Addr {
	if config != nil {
		return config.Address
	}
	return netip.MustParseAddr("127.0.0.1")
}

func (r *nodeRuntime) applyLinks(ctx context.Context, policy nodepolicy.Snapshot) error {
	if policy.OptionalLinks && (policy.Links == nil || len(policy.Links.Peers) == 0) {
		return r.links.Remove(ctx)
	}
	return r.links.Apply(ctx, *policy.Links)
}

func tcpResources(policy nodepolicy.Snapshot) nodepolicy.Snapshot {
	policy.Forwards = append([]nodepolicy.Forward(nil), policy.Forwards...)
	policy.Forwards = slices.DeleteFunc(policy.Forwards, func(plan nodepolicy.Forward) bool { return plan.UDP })
	policy.Engines = append([]nodepolicy.Engine(nil), policy.Engines...)
	for i := range policy.Engines {
		if policy.Engines[i].LoopbackTCP {
			policy.Engines[i].HysteriaPort = 0
		}
	}
	policy.Engines = slices.DeleteFunc(policy.Engines, func(plan nodepolicy.Engine) bool { return !plan.Enabled() })
	return policy
}

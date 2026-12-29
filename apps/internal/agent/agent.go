// Package agent coordinates recovery, policy activation and local node resources.
package agent

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
	"github.com/keshon/orem/apps/internal/relay"
	"github.com/keshon/orem/apps/internal/wireguard"
)

type linkDevice interface {
	Apply(context.Context, nodepolicy.LinkConfig) error
	Remove(context.Context) error
}

type nodeRuntime struct {
	source      nodepolicy.Source
	relay       *relay.Managed
	links       linkDevice
	activeLinks *nodepolicy.LinkConfig
	linksReady  bool
	exit        ExitRuntime
}

// ExitRuntime stages candidate engines and retires old engines at publication.
type ExitRuntime interface {
	Prepare(context.Context, netip.Addr, nodepolicy.Snapshot) error
	Reconcile(context.Context, netip.Addr, nodepolicy.Snapshot) error
	Commit(nodepolicy.Snapshot)
	Close() error
}

func Run(ctx context.Context, source nodepolicy.Source, allowedPorts string, interval time.Duration, exit ExitRuntime) error {
	device, err := wireguard.Open(ctx, source.Dir, source.Node)
	if err != nil {
		return err
	}
	source.Token, err = registration.Enroll(ctx, source.URL, source.Token, source.Dir, device.PublicKey)
	if err != nil {
		return err
	}
	source.LinkKey = device.PublicKey
	source.Unified = true
	source.RelayRoute = source.Node
	forwarder, err := relay.NewManaged(source, allowedPorts)
	if err != nil {
		return err
	}
	defer forwarder.Close()
	source = forwarder.Source()
	runtime := &nodeRuntime{source: source, links: device, exit: exit, relay: forwarder}
	nodepolicy.Poll(ctx, source, runtime, interval)
	return nil
}

func (r *nodeRuntime) Restore(ctx context.Context) (uint64, error) {
	saved, err := nodepolicy.ReadVerified(filepath.Join(r.source.Dir, "node-active.json"), r.source.Node, r.source.Key)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if saved.Links == nil && !saved.OptionalLinks {
		return 0, errors.New("saved node policy has no private links")
	}
	failures := r.applyLinks(ctx, saved)
	if failures != nil && saved.OptionalLinks {
		// Keep the committed TCP resources available while UDP links are repaired.
		saved = tcpResources(saved)
	}
	r.refreshRegistry(saved)
	if r.exit != nil {
		failures = errors.Join(failures, r.exit.Reconcile(ctx, linkAddress(saved.Links), saved))
	}
	failures = errors.Join(failures, r.relay.Restore(ctx, saved))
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
				recoveryErr = r.discardFirstPolicy(ctx, next)
			}
			err = errors.Join(err, recoveryErr)
		}
	}()
	if !r.linksReady || !nodepolicy.EqualLinks(r.activeLinks, next.Links) {
		err = r.applyLinks(ctx, next)
		if err != nil {
			return err
		}
	}
	stage, err := r.relay.Stage(ctx, next)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			stage.Discard()
		}
	}()
	if r.exit != nil {
		err = r.exit.Prepare(ctx, linkAddress(next.Links), next)
		if err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	err = r.source.Commit(candidate)
	if err != nil {
		return err
	}
	stage.Activate(ctx)
	if r.exit != nil {
		r.exit.Commit(next)
	}
	r.refreshRegistry(next)
	return nil
}

// Unified authorization reads the signed active snapshot. Retry its derived
// users file on every restore without reporting a committed policy as rejected.
func (r *nodeRuntime) refreshRegistry(policy nodepolicy.Snapshot) {
	if err := nodepolicy.WriteRegistry(r.source.Dir, policy); err != nil {
		log.Printf("refresh users file for %s: %v", r.source.Node, err)
	}
}

func linkAddress(config *nodepolicy.LinkConfig) netip.Addr {
	if config != nil {
		return config.Address
	}
	return netip.MustParseAddr("127.0.0.1")
}

func needsInterface(policy nodepolicy.Snapshot) bool {
	return !policy.OptionalLinks || (policy.Links != nil && len(policy.Links.Peers) > 0)
}

func (r *nodeRuntime) applyLinks(ctx context.Context, policy nodepolicy.Snapshot) error {
	var err error
	if needsInterface(policy) {
		err = r.links.Apply(ctx, *policy.Links)
	} else {
		err = r.links.Remove(ctx)
	}
	// A failed restore invalidates the cache even when the policy is unchanged.
	r.linksReady = err == nil
	if r.linksReady {
		r.activeLinks = policy.Links
	}
	return err
}

// Without a committed policy there is nothing to restore after a failed first apply.
func (r *nodeRuntime) discardFirstPolicy(ctx context.Context, policy nodepolicy.Snapshot) error {
	r.relay.Close()
	var err error
	if r.exit != nil {
		err = r.exit.Close()
	}
	if needsInterface(policy) {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = errors.Join(err, r.links.Remove(cleanup))
	}
	r.activeLinks = nil
	r.linksReady = false
	return err
}

func tcpResources(policy nodepolicy.Snapshot) nodepolicy.Snapshot {
	policy.Forwards = nil
	policy.Engines = slices.DeleteFunc(slices.Clone(policy.Engines), func(e nodepolicy.Engine) bool { return !e.Bind.IsValid() })
	return policy
}

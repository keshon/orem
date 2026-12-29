package relay

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type Managed struct {
	relay    relayRuntime
	forwards map[netip.AddrPort]*forwardSocket
}

func NewManaged(source nodepolicy.Source, allowedPorts string) (*Managed, error) {
	entries, err := managedListeners(allowedPorts, make(chan struct{}, 256))
	if err != nil {
		return nil, err
	}

	target := new(atomic.Pointer[string])
	target.Store(new(string))

	source.ListenerPorts = entries.advertisedPorts()
	source.MultiListener = true
	source.OccupiedPorts = occupiedPorts

	return &Managed{relay: relayRuntime{source: source, target: target, entries: entries}}, nil
}

// Source returns the policy source with the listener capabilities used for restoration.
func (r *Managed) Source() nodepolicy.Source { return r.relay.source }

func (r *Managed) Close() {
	for _, socket := range r.forwards {
		socket.close()
	}
	r.forwards = nil
	r.relay.entries.close()
}

func (r *Managed) Restore(ctx context.Context, saved nodepolicy.Snapshot) error {
	var failures, err error
	if saved.Relay != nil {
		_, err = r.relay.Restore(ctx)
		failures = errors.Join(failures, err)
	} else {
		r.relay.entries.close()
	}
	failures = errors.Join(failures, r.reconcileForwards(ctx, saved))

	return failures
}

type Stage struct {
	owner    *Managed
	entries  map[uint16]*managedEntry
	forwards forwardStage
}

// Stage reserves all sockets before the agent commits a signed policy.
func (r *Managed) Stage(ctx context.Context, next nodepolicy.Snapshot) (*Stage, error) {
	var entries map[uint16]*managedEntry
	if next.Relay != nil {
		if !relayPolicyMatchesMode(next.Relay, true) {
			return nil, errors.New("signed policy does not match the node relay mode")
		}
		var err error
		entries, err = r.relay.entries.stage(ctx, next.Relay, r.relay.source.Dir, r.relay.httpsCA, true)
		if err != nil {
			return nil, err
		}
	}
	forwards, err := r.stageForwards(next)
	stage := &Stage{r, entries, forwards}
	if err != nil {
		stage.Discard()
		return nil, err
	}
	return stage, nil
}

func (s *Stage) Discard() {
	s.owner.discardForwards(s.forwards)
	s.owner.relay.entries.closeStaged(s.entries)
}
func (s *Stage) Activate(ctx context.Context) {
	s.owner.relay.entries.activate(s.entries)
	s.owner.activateForwards(ctx, s.forwards)
}

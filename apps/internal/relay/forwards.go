package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
	"github.com/keshon/orem/apps/internal/wireguard"
)

type forwardSocket struct {
	udp    *net.UDPConn
	cancel context.CancelFunc
	done   chan struct{}
	target atomic.Pointer[netip.AddrPort]
}

type forwardStage struct {
	sockets map[netip.AddrPort]*forwardSocket
	plans   map[netip.AddrPort]nodepolicy.Forward
}

func (s *forwardSocket) close() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.udp != nil {
		s.udp.Close()
	}
}

func (r *nodeRuntime) reconcileForwards(ctx context.Context, snapshot nodepolicy.Snapshot) error {
	stage, err := r.stageForwards(snapshot)
	r.activateForwards(ctx, stage)
	return err
}

// stageForwards reserves new sockets without changing active targets or closing
// existing sockets. The caller activates them only after policy publication.
func (r *nodeRuntime) stageForwards(snapshot nodepolicy.Snapshot) (forwardStage, error) {
	for plan, socket := range r.forwards {
		select {
		case <-socket.done:
			socket.close()
			delete(r.forwards, plan)
		default:
		}
	}
	plans := snapshot.Forwards
	stage := forwardStage{sockets: make(map[netip.AddrPort]*forwardSocket, len(plans)), plans: make(map[netip.AddrPort]nodepolicy.Forward, len(plans))}
	var failures error
	for _, plan := range plans {
		if !enrollment.ValidRoute(plan.Route) || !plan.Bind.IsValid() || plan.Bind.Addr().IsUnspecified() || !r.relay.entries.ports[plan.Bind.Port()] || !wireguard.Pool.Contains(plan.Target.Addr()) || !plan.UDP || plan.Service != 0 || plan.Target.Port() == 0 || plan.Bind == plan.Target {
			failures = errors.Join(failures, errors.New("invalid private protocol forwarding plan"))
			continue
		}
		bind, err := forwardBind(plan.Bind, snapshot)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		key := bind
		if stage.sockets[key] != nil {
			failures = errors.Join(failures, errors.New("duplicate protocol listener bind"))
			continue
		}
		stage.plans[key] = plan
		if socket := r.forwards[key]; socket != nil {
			stage.sockets[key] = socket
			continue
		}
		socket := &forwardSocket{}
		socket.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("route %s protocol listener %s: %w", plan.Route, plan.Bind, err))
			continue
		}
		stage.sockets[key] = socket
	}
	return stage, failures
}

func (r *nodeRuntime) discardForwards(stage forwardStage) {
	for key, socket := range stage.sockets {
		if r.forwards[key] == nil {
			socket.close()
		}
	}
}

func (r *nodeRuntime) activateForwards(ctx context.Context, stage forwardStage) {
	for plan, socket := range r.forwards {
		if stage.sockets[plan] == nil {
			socket.close()
		}
	}
	for key, socket := range stage.sockets {
		plan := stage.plans[key]
		socket.target.Store(&plan.Target)
		if r.forwards[key] != nil {
			continue
		}
		socket.done = make(chan struct{})
		var runCtx context.Context
		runCtx, socket.cancel = context.WithCancel(ctx)
		go func() {
			defer close(socket.done)
			err := transport.ServeUDP(runCtx, socket.udp, transport.DatagramConfig{Upstream: &socket.target, MaxSessions: 256, IdleTimeout: 2 * time.Minute})
			if err != nil && runCtx.Err() == nil {
				log.Printf("route %s UDP forward: %v", plan.Route, err)
			}
		}()
	}
	r.forwards = stage.sockets
}

func forwardBind(endpoint netip.AddrPort, snapshot nodepolicy.Snapshot) (netip.AddrPort, error) {
	if snapshot.Links != nil && endpoint.Addr() == snapshot.Links.Address {
		return endpoint, nil
	}
	if snapshot.Relay == nil || endpoint.Addr().String() != snapshot.Relay.Address || wireguard.Pool.Contains(endpoint.Addr()) {
		return netip.AddrPort{}, errors.New("protocol listener does not belong to this node")
	}
	// The public address can be a provider NAT mapping, absent from local interfaces.
	return netip.AddrPortFrom(netip.IPv4Unspecified(), endpoint.Port()), nil
}

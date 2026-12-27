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
	"github.com/keshon/orem/apps/internal/links"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
)

type forwardSocket struct {
	tcp         net.Listener
	udp         *net.UDPConn
	cancel      context.CancelFunc
	done        chan struct{}
	target      atomic.Pointer[netip.AddrPort]
	destination atomic.Pointer[tcpDestination]
}

type tcpDestination struct {
	target  netip.AddrPort
	service nodepolicy.StreamService
	relay   *tcpRelay
}

type forwardKey struct {
	bind netip.AddrPort
	udp  bool
}

type forwardStage struct {
	sockets map[forwardKey]*forwardSocket
	plans   map[forwardKey]nodepolicy.Forward
}

func (s *forwardSocket) close() {
	if s.cancel != nil {
		s.cancel()
	}
	if s.tcp != nil {
		s.tcp.Close()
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
	stage := forwardStage{sockets: make(map[forwardKey]*forwardSocket, len(plans)), plans: make(map[forwardKey]nodepolicy.Forward, len(plans))}
	var failures error
	for _, plan := range plans {
		if !enrollment.ValidRoute(plan.Route) || !plan.Bind.IsValid() || plan.Bind.Addr().IsUnspecified() || !r.relay.entries.ports[plan.Bind.Port()] || (!links.Pool.Contains(plan.Target.Addr()) && !plan.Service.Valid()) || plan.UDP && plan.Service != 0 || plan.Service != 0 && !plan.Service.Valid() || plan.Target.Port() == 0 || plan.Bind == plan.Target {
			failures = errors.Join(failures, errors.New("invalid private protocol forwarding plan"))
			continue
		}
		if plan.Service != 0 {
			valid := false
			if snapshot.Relay != nil {
				for _, listener := range snapshot.Relay.ListenerPlans() {
					if listener.Route == plan.Route && listener.ForwardTo == "" && listener.Streams && listener.Identity.Gateway == plan.Target.String() {
						valid = true
					}
				}
			}
			if !valid {
				failures = errors.Join(failures, errors.New("stream forward has no matching authenticated entry"))
				continue
			}
		}
		bind, err := forwardBind(plan.Bind, snapshot)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		key := forwardKey{bind: bind, udp: plan.UDP}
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
		if plan.UDP {
			socket.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
		} else {
			socket.tcp, err = net.Listen("tcp4", bind.String())
		}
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
		destination := &tcpDestination{target: plan.Target, service: plan.Service}
		if plan.Service != 0 {
			entry := r.relay.entries.currentRoute(plan.Route)
			if entry != nil && entry.path != nil && entry.path.upstream == plan.Target.String() {
				target := new(atomic.Pointer[string])
				target.Store(&entry.path.upstream)
				destination.relay = &tcpRelay{route: plan.Route, upstream: target, tls: entry.path.tls, service: plan.Service}
			}
		}
		socket.destination.Store(destination)
		if r.forwards[key] != nil {
			continue
		}
		socket.done = make(chan struct{})
		if socket.udp != nil {
			var runCtx context.Context
			runCtx, socket.cancel = context.WithCancel(ctx)
			go func() {
				defer close(socket.done)
				err := transport.ServeUDP(runCtx, socket.udp, transport.DatagramConfig{Upstream: &socket.target, MaxSessions: 256, IdleTimeout: 2 * time.Minute})
				if err != nil && runCtx.Err() == nil {
					log.Printf("route %s UDP forward: %v", plan.Route, err)
				}
			}()
		} else {
			go func() {
				defer close(socket.done)
				err := transport.ServeTCP(socket.tcp, r.relay.entries.slots, func(front net.Conn) {
					destination := socket.destination.Load()
					if destination.service != 0 {
						if destination.relay != nil {
							destination.relay.forward(front)
						}
						return
					}
					transport.ForwardTCP(front, destination.target.String(), connectTimeout)
				})
				if err != nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("route %s TCP forward: %v", plan.Route, err)
				}
			}()
		}
	}
	r.forwards = stage.sockets
}

func forwardBind(endpoint netip.AddrPort, snapshot nodepolicy.Snapshot) (netip.AddrPort, error) {
	if snapshot.Links != nil && endpoint.Addr() == snapshot.Links.Address {
		return endpoint, nil
	}
	if snapshot.Relay == nil || endpoint.Addr().String() != snapshot.Relay.Address || links.Pool.Contains(endpoint.Addr()) {
		return netip.AddrPort{}, errors.New("protocol listener does not belong to this node")
	}
	// The public address can be a provider NAT mapping, absent from local interfaces.
	return netip.AddrPortFrom(netip.IPv4Unspecified(), endpoint.Port()), nil
}

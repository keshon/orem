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
	tcp    net.Listener
	udp    *net.UDPConn
	cancel context.CancelFunc
	done   chan struct{}
	target atomic.Pointer[netip.AddrPort]
}

type forwardKey struct {
	bind netip.AddrPort
	udp  bool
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

// reconcileForwards stages new sockets before releasing the previously applied listeners.
func (r *nodeRuntime) reconcileForwards(ctx context.Context, snapshot nodepolicy.Snapshot) error {
	for plan, socket := range r.forwards {
		select {
		case <-socket.done:
			socket.close()
			delete(r.forwards, plan)
		default:
		}
	}
	plans := snapshot.Forwards
	next := make(map[forwardKey]*forwardSocket, len(plans))
	targets := make(map[forwardKey]nodepolicy.Forward, len(plans))
	committed := false
	defer func() {
		if !committed {
			for plan, socket := range next {
				if r.forwards[plan] == nil {
					socket.close()
				}
			}
		}
	}()
	for _, plan := range plans {
		if !enrollment.ValidRoute(plan.Route) || !plan.Bind.IsValid() || plan.Bind.Addr().IsUnspecified() || !r.relay.entries.ports[plan.Bind.Port()] || !links.Pool.Contains(plan.Target.Addr()) || plan.Target.Port() == 0 || plan.Bind == plan.Target {
			return errors.New("invalid private protocol forwarding plan")
		}
		bind, err := forwardBind(plan.Bind, snapshot)
		if err != nil {
			return err
		}
		key := forwardKey{bind: bind, udp: plan.UDP}
		if next[key] != nil {
			return errors.New("duplicate protocol listener bind")
		}
		targets[key] = plan
		if socket := r.forwards[key]; socket != nil {
			next[key] = socket
			continue
		}
		socket := &forwardSocket{}
		if plan.UDP {
			socket.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
		} else {
			socket.tcp, err = net.Listen("tcp4", bind.String())
		}
		if err != nil {
			return fmt.Errorf("route %s protocol listener %s: %w", plan.Route, plan.Bind, err)
		}
		next[key] = socket
	}
	for plan, socket := range r.forwards {
		if next[plan] == nil {
			socket.close()
		}
	}
	for key, socket := range next {
		plan := targets[key]
		socket.target.Store(&plan.Target)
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
				err := transport.ServeTCP(socket.tcp, r.relay.entries.slots, func(front net.Conn) { transport.ForwardTCP(front, socket.target.Load().String(), connectTimeout) })
				if err != nil && !errors.Is(err, net.ErrClosed) {
					log.Printf("route %s TCP forward: %v", plan.Route, err)
				}
			}()
		}
	}
	r.forwards = next
	committed = true
	return nil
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

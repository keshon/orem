package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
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
func (r *nodeRuntime) reconcileForwards(ctx context.Context, plans []nodepolicy.Forward) error {
	next := make(map[nodepolicy.Forward]*forwardSocket, len(plans))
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
		if !enrollment.ValidRoute(plan.Route) || !plan.Bind.IsValid() || plan.Bind.Addr().IsUnspecified() || !r.relay.entries.ports[plan.Bind.Port()] || !links.Pool.Contains(plan.Target.Addr()) || plan.Target.Port() == 0 || plan.Bind == plan.Target || next[plan] != nil {
			return errors.New("invalid private protocol forwarding plan")
		}
		if socket := r.forwards[plan]; socket != nil {
			next[plan] = socket
			continue
		}
		socket := &forwardSocket{}
		var err error
		if plan.UDP {
			socket.udp, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(plan.Bind))
		} else {
			socket.tcp, err = net.Listen("tcp", plan.Bind.String())
		}
		if err != nil {
			return fmt.Errorf("route %s protocol listener %s: %w", plan.Route, plan.Bind, err)
		}
		next[plan] = socket
	}
	for plan, socket := range r.forwards {
		if next[plan] == nil {
			socket.close()
		}
	}
	for plan, socket := range next {
		if r.forwards[plan] != nil {
			continue
		}
		if socket.udp != nil {
			var runCtx context.Context
			runCtx, socket.cancel = context.WithCancel(ctx)
			go func() {
				err := transport.ServeUDP(runCtx, socket.udp, transport.DatagramConfig{Upstream: plan.Target, MaxSessions: 256, IdleTimeout: 2 * time.Minute})
				if err != nil && runCtx.Err() == nil {
					log.Printf("route %s UDP forward: %v", plan.Route, err)
				}
			}()
		} else {
			go func() {
				err := transport.ServeTCP(socket.tcp, r.relay.entries.slots, func(front net.Conn) { transport.ForwardTCP(front, plan.Target.String(), connectTimeout) })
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

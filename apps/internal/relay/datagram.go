package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/transport"
)

// The pilot uses pre-established private peer links. Public UDP belongs only
// on the entry; downstream listeners bind their assigned private addresses.
func runDatagram(ctx context.Context, listen, target string, limit int) error {
	bind, err := netip.ParseAddrPort(listen)
	if err != nil || bind.Addr().IsUnspecified() || bind.Addr().IsMulticast() || bind.Port() == 0 {
		return errors.New("datagram listener requires an explicit IP and port")
	}
	upstream, err := netip.ParseAddrPort(target)
	if err != nil || upstream.Port() == 0 || !upstream.Addr().IsPrivate() && !upstream.Addr().IsLoopback() {
		return errors.New("datagram upstream requires a private IP and port")
	}
	if bind == upstream {
		return errors.New("datagram upstream cannot be the listener")
	}
	if limit < 1 {
		return errors.New("datagram session limit must be positive")
	}
	listener, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return err
	}
	var endpoint atomic.Pointer[netip.AddrPort]
	endpoint.Store(&upstream)
	config := transport.DatagramConfig{Upstream: &endpoint, MaxSessions: limit, IdleTimeout: 2 * time.Minute}
	return transport.ServeUDP(ctx, listener, config)
}

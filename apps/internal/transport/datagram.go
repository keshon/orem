package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const datagramSize = 65536

// DatagramConfig bounds the lifetime and number of per-client UDP sockets.
// The listener and upstream are fixed by the caller's route configuration.
type DatagramConfig struct {
	Upstream    *atomic.Pointer[netip.AddrPort]
	MaxSessions int
	IdleTimeout time.Duration
}

type datagramRelay struct {
	config   DatagramConfig
	listener *net.UDPConn
	mu       sync.Mutex
	sessions map[netip.AddrPort]*datagramSession
	workers  sync.WaitGroup
}

type datagramSession struct {
	socket   *net.UDPConn
	deadline time.Time
}

// ServeUDP preserves datagram boundaries and return paths. It owns the listener
// and all session sockets until cancellation or a listener failure.
func ServeUDP(ctx context.Context, listener *net.UDPConn, config DatagramConfig) error {
	defer listener.Close()
	if config.Upstream == nil || config.Upstream.Load() == nil || !config.Upstream.Load().IsValid() || config.Upstream.Load().Port() == 0 || config.MaxSessions < 1 || config.IdleTimeout <= 0 {
		return errors.New("invalid datagram relay configuration")
	}
	relay := datagramRelay{config: config, listener: listener, sessions: make(map[netip.AddrPort]*datagramSession)}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	defer relay.close()

	buffer := make([]byte, datagramSize)
	for {
		n, peer, err := listener.ReadFromUDPAddrPort(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		relay.forward(peer, buffer[:n])
	}
}

func (r *datagramRelay) forward(peer netip.AddrPort, packet []byte) {
	r.mu.Lock()
	session := r.sessions[peer]
	if session == nil {
		if len(r.sessions) >= r.config.MaxSessions {
			r.mu.Unlock()
			return
		}
		// Existing client sessions keep their connected socket. A new session
		// observes the currently published next hop.
		upstream := r.config.Upstream.Load()
		socket, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(*upstream))
		if err != nil {
			r.mu.Unlock()
			return
		}
		session = &datagramSession{socket: socket}
		r.sessions[peer] = session
		r.workers.Add(1)
		go r.receive(peer, session)
	}
	err := r.touch(session)
	r.mu.Unlock()

	if err == nil {
		err = session.socket.SetWriteDeadline(time.Now().Add(time.Second))
	}
	if err == nil {
		_, err = session.socket.Write(packet)
	}
	if err != nil {
		r.mu.Lock()
		r.remove(peer, session)
		r.mu.Unlock()
	}
}

func (r *datagramRelay) touch(session *datagramSession) error {
	session.deadline = time.Now().Add(r.config.IdleTimeout)
	return session.socket.SetReadDeadline(session.deadline)
}

func (r *datagramRelay) receive(peer netip.AddrPort, session *datagramSession) {
	defer r.workers.Done()
	buffer := make([]byte, datagramSize)
	for {
		n, err := session.socket.Read(buffer)
		r.mu.Lock()
		if r.sessions[peer] != session {
			r.mu.Unlock()
			return
		}
		if err != nil {
			var netErr net.Error
			extended := errors.As(err, &netErr) && netErr.Timeout() && time.Now().Before(session.deadline)
			if extended {
				r.mu.Unlock()
				continue
			}
			r.remove(peer, session)
			r.mu.Unlock()
			return
		}
		err = r.touch(session)
		if err != nil {
			r.remove(peer, session)
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()

		_, err = r.listener.WriteToUDPAddrPort(buffer[:n], peer)
		if err != nil {
			r.mu.Lock()
			r.remove(peer, session)
			r.mu.Unlock()
			return
		}
	}
}

// remove must be called with mu held. A retired worker cannot remove its replacement.
func (r *datagramRelay) remove(peer netip.AddrPort, session *datagramSession) {
	if r.sessions[peer] == session {
		delete(r.sessions, peer)
	}
	session.socket.Close()
}

func (r *datagramRelay) close() {
	r.listener.Close()
	r.mu.Lock()
	for peer, session := range r.sessions {
		r.remove(peer, session)
	}
	r.mu.Unlock()
	r.workers.Wait()
}

package relay

import (
	"net"
	"net/netip"
	"slices"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// Accept rejects outsiders before ServeTCP assigns a connection slot or starts
// TLS. A missing, invalid or empty signed policy admits no network peers.
type gatewayPeerListener struct {
	net.Listener
	policy nodepolicy.InstalledPolicy
}

func (l *gatewayPeerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, parseErr := netip.ParseAddrPort(conn.RemoteAddr().String())
		policy, readErr := l.policy.Read()
		if parseErr == nil && readErr == nil && slices.Contains(policy.TCPPeers, peer.Addr().Unmap()) {
			return conn, nil
		}
		conn.Close()
	}
}

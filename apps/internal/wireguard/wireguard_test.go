package wireguard

import (
	"encoding/base64"
	"net/netip"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestValidatePorts(t *testing.T) {
	key := make([]byte, 32)
	key[0] = 1
	config := nodepolicy.LinkConfig{
		Address: netip.MustParseAddr("10.247.1.2"),
		Port:    29546,
		Peers: []nodepolicy.LinkPeer{{
			Node:      "exit",
			Address:   netip.MustParseAddr("10.247.1.3"),
			Endpoint:  netip.MustParseAddrPort("192.0.2.10:29546"),
			PublicKey: base64.StdEncoding.EncodeToString(key),
		}},
	}
	for _, port := range []uint16{0, 1, 80, 442, 443, 444, 1023, 1024, 8443, 29546, 65535} {
		valid := port == 443 || port >= 1024
		config.Port = port
		config.Peers[0].Endpoint = netip.MustParseAddrPort("192.0.2.10:29546")
		err := Validate(config)
		if (err == nil) != valid {
			t.Errorf("local port %d: %v", port, err)
		}

		config.Port = 29546
		config.Peers[0].Endpoint = netip.AddrPortFrom(config.Peers[0].Endpoint.Addr(), port)
		err = Validate(config)
		if (err == nil) != valid {
			t.Errorf("peer port %d: %v", port, err)
		}
	}

	config.Port = 443
	config.Peers[0].Endpoint = netip.MustParseAddrPort("192.0.2.10:443")
	err := Validate(config)
	if err != nil {
		t.Fatalf("both endpoints on UDP 443: %v", err)
	}
}

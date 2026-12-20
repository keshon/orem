package relay

import (
	"net/netip"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestForwardBindPreservesPrivateInterfaceBehindNAT(t *testing.T) {
	snapshot := nodepolicy.Snapshot{
		Relay: &nodepolicy.RelayConfig{Address: "192.0.2.10"},
		Links: &nodepolicy.LinkConfig{Address: netip.MustParseAddr("10.247.1.2")},
	}
	for _, test := range []struct {
		endpoint string
		want     string
	}{
		{"192.0.2.10:31000", "0.0.0.0:31000"},
		{"10.247.1.2:31000", "10.247.1.2:31000"},
		{"10.247.1.3:31000", ""},
		{"192.0.2.11:31000", ""},
	} {
		bind, err := forwardBind(netip.MustParseAddrPort(test.endpoint), snapshot)
		if test.want == "" {
			if err == nil {
				t.Fatalf("accepted foreign listener %s", test.endpoint)
			}
			continue
		}
		if err != nil || bind.String() != test.want {
			t.Fatalf("bind %s: got %s, error %v", test.endpoint, bind, err)
		}
	}
}

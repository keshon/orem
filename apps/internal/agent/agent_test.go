package agent

import (
	"net/netip"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestTCPRestoreDoesNotDependOnFailedUDPResources(t *testing.T) {
	before := nodepolicy.Snapshot{Registry: "same-grants", OptionalLinks: true, Forwards: []nodepolicy.Forward{{Route: "path", Service: nodepolicy.StreamNaive}, {Route: "path", UDP: true}}, Engines: []nodepolicy.Engine{{Route: "path", RealityPort: 30000, TrojanPort: 30001, HysteriaPort: 30000}, {Route: "direct", Bind: netip.MustParseAddr("192.0.2.1"), HysteriaPort: 31000}}}
	tcp := tcpResources(before)
	if len(tcp.Forwards) != 0 || tcp.Registry != before.Registry || len(tcp.Engines) != 1 || tcp.Engines[0] != before.Engines[1] {
		t.Fatal("UDP repair changed independent TCP or public direct resources")
	}
	if before.Engines[0].HysteriaPort != 30000 || len(before.Forwards) != 2 {
		t.Fatal("UDP repair modified the authoritative policy")
	}
}

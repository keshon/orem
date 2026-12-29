package panel

import (
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
)

func TestParseOccupiedPorts(t *testing.T) {
	for _, value := range []string{"", "unavailable", "0", "80", "65536", "30000,,30001", "-1", strings.Repeat("30000,", 4096) + "30000"} {
		if _, err := parseOccupiedPorts(value); err == nil {
			t.Errorf("accepted %q", value[:min(len(value), 40)])
		}
	}
	ports, err := parseOccupiedPorts("none")
	if err != nil || ports == nil || len(ports) != 0 {
		t.Fatal("an empty report must be distinguishable from a missing report")
	}
	ports, err = parseOccupiedPorts("30000,30001,65535")
	if err != nil || len(ports) != 3 || ports[2] != 65535 {
		t.Fatalf("ports = %v, error = %v", ports, err)
	}
}

func TestHysteriaReservationRequiresFreshPortReport(t *testing.T) {
	p := &policyService{dir: t.TempDir(), seen: map[string]time.Time{"exit": time.Now()}}
	record := fleet.Record{Protocols: true, Node: &fleet.Node{Address: netip.MustParseAddr("192.0.2.1"), PrivateAddress: netip.MustParseAddr("10.0.0.1"), ExitHost: "exit.example.com"}}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fleet.RecordPath(p.dir, "exit"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	reservation := routing.HysteriaReservation{ID: "test", Nodes: []string{"exit"}}
	if _, err := p.reserveProtocols(reservation, true); err == nil {
		t.Fatal("allocated ports without a report")
	}
	p.portReports = map[string][]uint16{"exit": {30000}}
	p.seen["exit"] = time.Now().Add(-2 * nodeFreshness)
	if _, err := p.reserveProtocols(reservation, true); err == nil {
		t.Fatal("allocated ports using a stale report")
	}
	p.seen["exit"] = time.Now()
	path, err := p.reserveProtocols(reservation, true)
	if err != nil || path.Engine.HysteriaPort != 30001 {
		t.Fatalf("reservation = %+v, error = %v", path.Engine, err)
	}
	p.portReports = nil
	reused, err := p.reserveProtocols(reservation, true)
	if err != nil || reused.Engine != path.Engine || reused.Public != path.Public {
		t.Fatal("retry changed an existing reservation or its credentials")
	}
}

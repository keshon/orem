package controller

import (
	"github.com/keshon/orem/apps/internal/stackstate"
	"net/netip"
	"slices"
	"testing"
)

func TestProtocolPlanReservesDistinctPortsAcrossRelays(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.1:20000")
	second := netip.MustParseAddrPort("192.0.2.2:20000")
	caps := map[string]ProtocolNode{
		"first":  {Address: first.Addr(), PrivateAddress: netip.MustParseAddr("10.0.0.1"), FirstPort: 20000, LastPort: 20005},
		"second": {Address: second.Addr(), PrivateAddress: netip.MustParseAddr("10.0.0.2"), FirstPort: 20000, LastPort: 20005},
		"exit":   {Address: netip.MustParseAddr("192.0.2.3"), PrivateAddress: netip.MustParseAddr("10.0.0.3"), ExitHost: "exit.example.com"},
	}
	reservation := ProtocolReservation{ID: "path", StableID: "stable", Nodes: []string{"first", "second", "exit"}, Hops: []netip.AddrPort{first, second}}
	path, err := PlanProtocols(reservation, caps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if path.Engine.CredentialRoute != "stable" || path.Public.HysteriaPort == first.Port() {
		t.Fatal("invalid public protocol allocation")
	}
	for _, id := range []string{"first", "second"} {
		f := path.Forwards[id]
		if len(f) != 1 || !f[0].UDP {
			t.Fatalf("invalid transport forwarding for %s", id)
		}
	}
	if path.Forwards["first"][0].Target != path.Forwards["second"][0].Bind {
		t.Fatal("relay chain is disconnected")
	}
	for _, test := range []struct {
		name  string
		count int
	}{
		{"none", 1}, {"hysteria2", 0},
	} {
		disabled, err := stackstate.ParseDisabledProtocols(test.name)
		if err != nil {
			t.Fatal(err)
		}
		engine := path.ActiveEngine(disabled)
		if engine.Enabled() != (test.count != 0) {
			t.Fatal("exit listeners do not match global switches")
		}
		for _, id := range []string{"first", "second"} {
			active := path.ActiveForwards(id, disabled)
			if len(active) != test.count {
				t.Fatal("incorrect relay listener count")
			}
		}
	}
	if path.ActiveEngine(0) != path.Engine || !slices.Equal(path.ActiveForwards("first", 0), path.Forwards["first"]) {
		t.Fatal("toggling changed port reservations")
	}
	_, err = PlanProtocols(reservation, caps, map[string]ProtocolPath{"existing": path})
	if err == nil {
		t.Fatal("allocated an already reserved port")
	}
}

func TestProtocolPlanSkipsHostPorts(t *testing.T) {
	hop := netip.MustParseAddrPort("192.0.2.1:31000")
	caps := map[string]ProtocolNode{
		"relay": {Address: hop.Addr(), PrivateAddress: netip.MustParseAddr("10.0.0.1"), FirstPort: 31000, LastPort: 31005, OccupiedPorts: []uint16{31001, 31002}},
		"exit":  {Address: netip.MustParseAddr("192.0.2.2"), PrivateAddress: netip.MustParseAddr("10.0.0.2"), ExitHost: "exit.example.com", OccupiedPorts: []uint16{30000, 30002}},
	}
	reservation := ProtocolReservation{ID: "test", Nodes: []string{"relay", "exit"}, Hops: []netip.AddrPort{hop}}
	path, err := PlanProtocols(reservation, caps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if path.Engine.HysteriaPort != 30001 || path.Public.HysteriaPort != 31003 {
		t.Fatalf("occupied host port allocated: engine=%+v public=%+v", path.Engine, path.Public)
	}
	relay := caps["relay"]
	relay.OccupiedPorts = append(relay.OccupiedPorts, hop.Port())
	caps["relay"] = relay
	if _, err := PlanProtocols(reservation, caps, nil); err == nil {
		t.Fatal("accepted an occupied entry port")
	}
	delete(caps, "relay")
	exit := caps["exit"]
	for port := uint16(30000); port <= 30999; port++ {
		exit.OccupiedPorts = append(exit.OccupiedPorts, port)
	}
	caps["exit"] = exit
	if _, err := PlanProtocols(ProtocolReservation{ID: "full", Nodes: []string{"exit"}}, caps, nil); err == nil {
		t.Fatal("allocated a port when the engine range was exhausted")
	}
}

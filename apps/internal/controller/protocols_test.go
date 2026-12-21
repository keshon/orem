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
	if path.Engine.CredentialRoute != "stable" || path.Public.RealityPort == first.Port() || path.Public.RealityPort == path.Public.TrojanPort {
		t.Fatal("invalid public protocol allocation")
	}
	for _, id := range []string{"first", "second"} {
		f := path.Forwards[id]
		if len(f) != 3 || !f[2].UDP || f[0].Bind != f[2].Bind || f[0].Target != f[2].Target {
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
		{"none", 3}, {"vless", 2}, {"trojan", 2}, {"hysteria2", 2}, {"vless,trojan,hysteria2", 0},
	} {
		disabled, err := stackstate.ParseDisabledProtocols(test.name)
		if err != nil {
			t.Fatal(err)
		}
		engine := path.ActiveEngine(disabled)
		if engine.Enabled() != (test.count != 0) || (engine.RealityPort != 0) != disabled.Enabled(stackstate.VLESS) ||
			(engine.TrojanPort != 0) != disabled.Enabled(stackstate.Trojan) || (engine.HysteriaPort != 0) != disabled.Enabled(stackstate.Hysteria2) {
			t.Fatal("exit listeners do not match global switches")
		}
		for _, id := range []string{"first", "second"} {
			active := path.ActiveForwards(id, disabled)
			if len(active) != test.count {
				t.Fatal("incorrect relay listener count")
			}
			for index, protocol := range []stackstate.Protocol{stackstate.VLESS, stackstate.Trojan, stackstate.Hysteria2} {
				if slices.Contains(active, path.Forwards[id][index]) != disabled.Enabled(protocol) {
					t.Fatalf("incorrect %s forwarding on %s", protocol, id)
				}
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

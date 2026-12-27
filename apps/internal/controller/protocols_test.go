package controller

import (
	"encoding/json"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
	"net/netip"
	"slices"
	"strings"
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
	if path.Engine.RealityPort != 30001 || path.Engine.TrojanPort != 30003 || path.Public.RealityPort != 31003 || path.Public.TrojanPort != 31004 {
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

func TestStreamServicesAreIndependentOfSavedForwardOrder(t *testing.T) {
	reality := netip.MustParseAddrPort("192.0.2.1:31001")
	trojan := netip.MustParseAddrPort("192.0.2.1:31002")
	plans := []nodepolicy.Forward{{Route: "path", Bind: reality, Target: netip.MustParseAddrPort("10.247.1.3:30000")}, {Route: "path", Bind: trojan, Target: netip.MustParseAddrPort("10.247.1.3:30001")}, {Route: "path", Bind: reality, Target: netip.MustParseAddrPort("10.247.1.3:30000"), UDP: true}}
	for _, order := range [][]int{{0, 1, 2}, {1, 0, 2}, {2, 1, 0}} {
		path := ProtocolPath{Nodes: []string{"entry", "exit"}, TCPUpstream: netip.MustParseAddrPort("192.0.2.2:17442"), Forwards: map[string][]nodepolicy.Forward{"entry": {plans[order[0]], plans[order[1]], plans[order[2]]}}}
		for _, plan := range path.ActiveForwards("entry", 0) {
			if plan.UDP {
				continue
			}
			want := nodepolicy.StreamReality
			if plan.Bind == trojan {
				want = nodepolicy.StreamTrojan
			}
			if plan.Service != want {
				t.Fatalf("order %v port %d: service %d, want %d", order, plan.Bind.Port(), plan.Service, want)
			}
		}
		disabled, err := stackstate.ParseDisabledProtocols("vless")
		if err != nil {
			t.Fatal(err)
		}
		for _, plan := range path.ActiveForwards("entry", disabled) {
			if !plan.UDP && plan.Service != nodepolicy.StreamTrojan {
				t.Fatal("selector and protocol switches disagree")
			}
		}
		raw, err := json.Marshal(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "17442") || strings.Contains(string(raw), "streamGateway") || strings.Contains(string(raw), "TCPUpstream") {
			t.Fatal("derived TCP upstream persisted with reservations")
		}
	}
}

package routing

import (
	"net/netip"
	"testing"
)

func TestTransitTargets(t *testing.T) {
	hops := []Transit{{Node: "a", Endpoint: netip.MustParseAddrPort("192.0.2.1:31001")}, {Node: "b", Endpoint: netip.MustParseAddrPort("192.0.2.2:31002")}}
	private := map[string]netip.Addr{"a": netip.MustParseAddr("10.247.1.1"), "b": netip.MustParseAddr("10.247.1.2")}
	if PlanTransits(hops, "exit", private) != "10.247.1.1:31001" || hops[0].Target != "10.247.1.2:31002" || hops[1].Target != "exit" || hops[0].Bind != "10.247.1.1" {
		t.Fatal(hops)
	}
	if PlanTransits(hops, "exit", nil) != "192.0.2.1:31001" || hops[0].Target != "192.0.2.2:31002" || hops[1].Bind != "" || hops[0].Bind != "" {
		t.Fatal(hops)
	}
	if PlanTransits(nil, "exit", nil) != "exit" {
		t.Fatal("direct target changed")
	}
}

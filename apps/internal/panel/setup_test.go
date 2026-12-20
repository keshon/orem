package panel

import (
	"slices"
	"testing"
)

func TestSetupNodesPreserveRouteEndpointsAndUnattachedRegistration(t *testing.T) {
	topology := stackTopology{
		Exit:       "proxy.example.com",
		NodeLabels: map[string]string{"relay:192.0.2.10:443": "East"},
		Routes: []setupRoute{
			{ID: "relay", Hops: []string{"192.0.2.10:443"}, ExitID: "local"},
			{ID: "chain", Hops: []string{"192.0.2.20:443", "192.0.2.10:443"}, ExitID: "remote", Host: "exit.example.com"},
		},
	}
	nodes := topology.nodes([]exitStatus{{ID: "remote", RelayPort: 17442}, {ID: "pending"}})
	ids := make([]string, 0, len(nodes))
	for _, node := range nodes {
		ids = append(ids, node.ID)
		if node.ID == "exit:remote" && (node.Address != "exit.example.com:443" || node.Policy == nil || node.Policy.RelayPort != 17442) {
			t.Fatalf("managed exit did not retain its endpoint and status: %+v", node)
		}
		if node.ID == "exit:pending" && (node.Address != "" || node.Policy == nil || node.Policy.ID != "pending") {
			t.Fatalf("unattached registration did not remain visible: %+v", node)
		}
		if node.ID == "relay:192.0.2.10:443" && node.Name != "East" {
			t.Fatal("shared relay lost its display name")
		}
	}
	want := []string{"device", "exit:local", "exit:pending", "exit:remote", "relay:192.0.2.10:443", "relay:192.0.2.20:443"}
	if !slices.Equal(ids, want) {
		t.Fatalf("node IDs = %v, want %v", ids, want)
	}
}

func TestSetupRelayLabelSurvivesPortMigration(t *testing.T) {
	topology := stackTopology{
		Exit: "proxy.example.com",
		NodeLabels: map[string]string{
			"relay:192.0.2.10:443": "East",
			"relay:192.0.2.20":     "West",
		},
		Routes: []setupRoute{
			{ID: "relay", Hops: []string{"192.0.2.10:31031", "192.0.2.20:31031"}, ExitID: "local"},
		},
	}
	for _, node := range topology.nodes(nil) {
		if node.ID == "relay:192.0.2.10:31031" && node.Name != "East" || node.ID == "relay:192.0.2.20:31031" && node.Name != "West" {
			t.Fatalf("relay lost its server label: %+v", node)
		}
	}
}

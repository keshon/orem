package nodeinstall

import (
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "capabilities" {
		fmt.Println(os.Getenv("OREM_TEST_RELEASE_CAPABILITIES"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestIncompatibleReleaseIsRejectedBeforeActivation(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, features := range []string{"", nodepolicy.MTLSCapability, nodepolicy.TCPPeerCapability, nodepolicy.MTLSCapability + " " + nodepolicy.TCPPeerCapability} {
		t.Setenv("OREM_TEST_RELEASE_CAPABILITIES", features)
		_, err := releaseAssets(t.Context(), binary, nodepolicy.Snapshot{OptionalLinks: true})
		compatible := features == nodepolicy.MTLSCapability+" "+nodepolicy.TCPPeerCapability
		if (err == nil) != compatible {
			t.Fatalf("capabilities %q: %v", features, err)
		}
	}
	if _, err := releaseAssets(t.Context(), "not-an-executable", nodepolicy.Snapshot{}); err == nil {
		t.Fatal("accepted unreadable release capabilities")
	}
}

func TestTransitionAssets(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("OREM_TEST_RELEASE_CAPABILITIES", nodepolicy.MTLSCapability+" "+nodepolicy.TCPPeerCapability+" naive-hysteria-v1")
	active := nodepolicy.Snapshot{OptionalLinks: true, Engines: []nodepolicy.Engine{{HysteriaPort: 31000}}, Forwards: []nodepolicy.Forward{{UDP: true}}}
	files, err := releaseAssets(t.Context(), binary, active)
	if err != nil || !slices.Equal(files, []string{"connect.caddy", "egress.json", "orem-auth", "orem-caddy", "orem-hysteria", "orem-uot"}) {
		t.Fatalf("unexpected two-protocol release: %v %v", files, err)
	}
	for _, policy := range []nodepolicy.Snapshot{
		{Engines: []nodepolicy.Engine{{RealityPort: 31000}}},
		{Engines: []nodepolicy.Engine{{TrojanPort: 31001}}},
		{Forwards: []nodepolicy.Forward{{UDP: false}}},
	} {
		if _, err := releaseAssets(t.Context(), binary, policy); err == nil {
			t.Fatal("accepted an active Xray policy")
		}
	}
	t.Setenv("OREM_TEST_RELEASE_CAPABILITIES", nodepolicy.MTLSCapability+" "+nodepolicy.TCPPeerCapability)
	files, err = releaseAssets(t.Context(), binary, active)
	if err != nil || !slices.Contains(files, "orem-xray") {
		t.Fatalf("rollback assets: %v %v", files, err)
	}
}

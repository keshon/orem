package nodeinstall

import (
	"fmt"
	"os"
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
		err := checkReleaseCompatibility(t.Context(), binary, nodepolicy.Snapshot{OptionalLinks: true})
		compatible := features == nodepolicy.MTLSCapability+" "+nodepolicy.TCPPeerCapability
		if (err == nil) != compatible {
			t.Fatalf("capabilities %q: %v", features, err)
		}
	}
	// An old, unmigrated policy needs no new capability and no probe process.
	err = checkReleaseCompatibility(t.Context(), "not-an-executable", nodepolicy.Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
}

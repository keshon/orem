package panel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestExistingIPv4Exit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "routes.conf"), []byte("# exit-route archive remote 192.0.2.10 u1111111111111111\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "remote.registration"), []byte("{\"RelayPort\":17442,\"RelayVersion\":1,\"Applied\":1,\"RelayControl\":\"fixture\"}"), 0600); err != nil {
		t.Fatal(err)
	}
	p := panel{policies: &policyService{dir: dir, registry: filepath.Join(dir, "users"), seen: map[string]time.Time{"remote": time.Now()}}}
	x, err := p.relayExit("remote")
	if err != nil || x.host != "192.0.2.10" || stackstate.ValidExitHost(x.host) {
		t.Fatalf("existing exit %q: %v", x.host, err)
	}
	for _, host := range []string{"", "::1", "::ffff:192.0.2.10", "a..example", "localhost"} {
		if storedExitHost(host) {
			t.Errorf("accepted %q", host)
		}
	}
}

package fleet

import (
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/registration"
)

func TestInstallerUsesReleaseAssets(t *testing.T) {
	for _, host := range []string{"", "exit.example.com"} {
		cmd, err := InstallCommand(registration.Config{ExitHost: host}, "node:test", "", "")
		if err != nil {
			t.Fatal(err)
		}
		cleanup, _, ok := strings.Cut(cmd, "' EXIT")
		if !ok {
			t.Fatal("missing installer cleanup")
		}
		for _, asset := range registration.ExitAssets() {
			want := host != ""
			if strings.Contains(cleanup, "$scratch/"+asset) != want || strings.Contains(cmd, "/usr/local/share/orem/"+asset) != want {
				t.Errorf("exit %q: extraction or cleanup mismatch for %s", host, asset)
			}
		}
	}
}

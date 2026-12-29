package naive

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestStartUsesInstalledAssets(t *testing.T) {
	got := map[string][]string{}
	Start("assets", "runtime", "state", "peers", []string{"-exit-policy-unified"}, func(_ string, binary string, args []string) { got[binary] = args })
	want := map[string][]string{
		"orem-auth":  {"-listen", "127.0.0.1:8081", "-registry", filepath.Join("state", "users"), "-enrollment-state", "peers", "-exit-policy-unified"},
		"orem-uot":   {"run", "-c", filepath.Join("runtime", "egress.json")},
		"orem-caddy": {"run", "--config", filepath.Join("runtime", "Caddyfile"), "--adapter", "caddyfile"},
	}
	if len(got) != len(want) {
		t.Fatalf("unexpected processes %v", got)
	}
	for name, args := range want {
		if !slices.Equal(got[filepath.Join("assets", name)], args) {
			t.Errorf("wrong arguments for %s", name)
		}
	}
}

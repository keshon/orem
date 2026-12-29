package registration

import (
	"os"
	"os/exec"
	"testing"
)

func TestNodeImageAssets(t *testing.T) {
	image := os.Getenv("OREM_TEST_NODE_IMAGE")
	if image == "" {
		t.Skip("requires a locally built node image")
	}
	args := []string{"run", "--rm", "--network", "none", "--entrypoint", "/bin/sh", image, "-ec",
		`for asset do
   path=/usr/local/share/orem/$asset
   test -s "$path" || { echo "missing or empty $asset"; exit 1; }
   case "$asset" in orem-*) test -x "$path" || { echo "not executable: $asset"; exit 1; } ;; esac
 done`, "check-assets"}
	out, err := exec.CommandContext(t.Context(), "docker", append(args, ExitAssets()...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("node image assets: %v: %s", err, out)
	}
}

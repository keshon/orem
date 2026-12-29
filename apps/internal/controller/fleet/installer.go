package fleet

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/keshon/orem/apps/internal/registration"
)

func shellWord(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func InstallCommand(reg registration.Config, image, archiveURL, archiveHash string) (string, error) {
	data, err := json.Marshal(reg)
	if err != nil {
		return "", err
	}
	var script strings.Builder
	script.WriteString("sh <<'OREM_INSTALL'\nset -eu\numask 077\nscratch=$(mktemp -d)\ntrap 'rm -f -- \"$scratch/node\" \"$scratch/image.tar\" \"$scratch/orem-caddy\" \"$scratch/orem-auth\" \"$scratch/orem-uot\" \"$scratch/orem-hysteria\" \"$scratch/connect.caddy\" \"$scratch/egress.json\"; rmdir -- \"$scratch\"' EXIT\n")
	script.WriteString("if [ \"$(id -u)\" -ne 0 ]; then printf '%s\\n' 'Run as root.' >&2; exit 1; fi\n")
	script.WriteString("if ! command -v docker >/dev/null 2>&1; then\n  apt-get update\n  apt-get install -y --no-install-recommends docker.io ca-certificates curl\n  systemctl enable --now docker\nfi\n")
	if archiveURL != "" {
		fmt.Fprintf(&script, "curl --proto '=https' -fsS -o \"$scratch/image.tar\" %s\nprintf '%%s  %%s\\n' %s \"$scratch/image.tar\" | sha256sum --check --status\ndocker load -i \"$scratch/image.tar\"\n", shellWord(archiveURL), shellWord(archiveHash))
	} else {
		fmt.Fprintf(&script, "docker image inspect %s >/dev/null 2>&1 || docker pull %s\n", shellWord(image), shellWord(image))
	}
	if reg.ExitHost != "" {
		for _, asset := range []string{"orem-caddy", "orem-auth", "orem-uot", "orem-hysteria", "connect.caddy", "egress.json"} {
			fmt.Fprintf(&script, "docker run --rm --network none --entrypoint cat %s /usr/local/share/orem/%s > \"$scratch/%s\"\n", shellWord(image), asset, asset)
		}
	}
	fmt.Fprintf(&script, "docker run --rm --network none --entrypoint cat %s /usr/local/bin/route-relay > \"$scratch/node\"\nchmod 700 \"$scratch/node\"\n\"$scratch/node\" install <<'OREM_REGISTRATION'\n%s\nOREM_REGISTRATION\nOREM_INSTALL\n", shellWord(image), data)
	return script.String(), nil
}

// allocateLinkAddress runs under the registration lock and reserves one /16 address per node.

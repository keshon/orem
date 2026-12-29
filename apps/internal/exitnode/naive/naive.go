// Package naive configures Caddy, the authorizer and UDP over TCP.
package naive

import "path/filepath"

// Start delegates process supervision to the exit node.
func Start(assets, dir, state, peers string, policyArgs []string, start func(string, string, []string)) {
	start("authorizer", filepath.Join(assets, "orem-auth"), append([]string{"-listen", "127.0.0.1:8081", "-registry", filepath.Join(state, "users"), "-enrollment-state", peers}, policyArgs...))
	start("UoT", filepath.Join(assets, "orem-uot"), []string{"run", "-c", filepath.Join(dir, "egress.json")})
	start("Caddy", filepath.Join(assets, "orem-caddy"), []string{"run", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile"})
}

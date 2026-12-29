package registration

// ExitAssets lists the files shipped with a managed exit in release hash order.
func ExitAssets() []string {
	return []string{"connect.caddy", "egress.json", "orem-auth", "orem-caddy", "orem-hysteria", "orem-uot"}
}

package hysteria

import (
	"net/netip"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestProtocolFallbacksUseLocalWebsite(t *testing.T) {
	address := netip.MustParseAddr("192.0.2.1")
	plan := nodepolicy.Engine{HysteriaPort: 30000}
	const webFallback = "127.0.0.1:9446"
	hysteria := hysteriaConfig(address, plan.HysteriaPort, "cert.pem", "key.pem", "http://127.0.0.1:10001/auth", "127.0.0.1:10002", "secret", webFallback)
	if hysteria.Masquerade.Type != "proxy" || hysteria.Masquerade.Proxy.URL != "http://"+webFallback || !hysteria.Masquerade.Proxy.RewriteHost {
		t.Fatal("Hysteria masquerade must use the private HTTP handler")
	}
}

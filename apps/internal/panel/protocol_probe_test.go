package panel

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/health"
	"github.com/keshon/orem/apps/internal/stackstate"
)

// The Linux namespace acceptance fixture supplies the exact old exported link.
func TestPublishedProfileTraffic(t *testing.T) {
	raw := os.Getenv("OREM_TEST_PROFILE")
	if raw == "" {
		t.Skip("requires an isolated route fixture")
	}
	link, err := url.Parse(raw)
	if err != nil {
		t.Fatal("invalid fixture link")
	}
	endpoint, err := netip.ParseAddrPort(link.Host)
	if err != nil {
		host, portText, err := net.SplitHostPort(link.Host)
		if err != nil {
			t.Fatal("invalid fixture endpoint")
		}
		addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", host)
		if err != nil || len(addresses) == 0 {
			t.Fatal("could not resolve fixture endpoint")
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			t.Fatal("invalid fixture port")
		}
		endpoint = netip.AddrPortFrom(addresses[0].Unmap(), uint16(port))
	}
	ca := os.Getenv("SSL_CERT_FILE")
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	host := link.Query().Get("sni")
	if host == "" {
		host = link.Hostname()
	}
	switch stackstate.Protocol(link.Scheme) {
	case stackstate.Naive:
		secret, _ := link.User.Password()
		enrollment := &relayEnrollment{probeCA: ca}
		err = enrollment.verifyRouteTraffic(ctx, host, endpoint, routeProbe{login: link.User.Username(), password: secret})
	default:
		port, _ := strconv.ParseUint(link.Port(), 10, 16)
		plan := stackstate.ProtocolProfiles{RealityPort: uint16(port), TrojanPort: uint16(port), HysteriaPort: uint16(port), RealityPublic: link.Query().Get("pbk"), ShortID: link.Query().Get("sid")}
		err = health.VerifyProtocol(ctx, ca, host, endpoint.Addr(), plan, stackstate.Protocol(link.Scheme), link.User.Username())
	}
	if os.Getenv("OREM_TEST_DENIED") == "1" {
		if err == nil {
			t.Fatal("revoked profile still serves traffic")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

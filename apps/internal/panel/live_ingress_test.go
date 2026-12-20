package panel

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// A real profile is supplied through a private file for opt-in field acceptance.
func TestLiveNaiveRoute(t *testing.T) {
	path := os.Getenv("OREM_LIVE_PROFILE_FILE")
	if path == "" {
		t.Skip("no live profile supplied")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := url.Parse(strings.TrimSpace(string(raw)))
	if err != nil || profile.Scheme != "naive+https" || profile.User == nil {
		t.Fatal("invalid live profile")
	}
	host := profile.Query().Get("sni")
	if host == "" {
		host = profile.Hostname()
	}
	port := profile.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", profile.Hostname())
	if err != nil || len(addresses) == 0 {
		t.Fatal("cannot resolve live profile")
	}
	endpoint, err := netip.ParseAddrPort(net.JoinHostPort(addresses[0].Unmap().String(), port))
	if err != nil {
		t.Fatal("invalid live endpoint")
	}
	secret, _ := profile.User.Password()
	probe := routeProbe{login: profile.User.Username(), password: secret}
	err = (&relayEnrollment{}).verifyRouteTraffic(ctx, host, endpoint, probe)
	if err != nil {
		t.Fatal(err)
	}
}

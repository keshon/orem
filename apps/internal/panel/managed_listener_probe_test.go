package panel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestManagedProbeUsesAuthenticatedHTTP2Connect(t *testing.T) {
	seen := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodConnect || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seen <- r.Host
		w.Header().Set("Padding", "test")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		body := make([]byte, 4)
		if _, err := io.ReadFull(r.Body, body); err != nil {
			return
		}
		w.Write(body)
		w.(http.Flusher).Flush()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tunnel, err := openProbeTunnel(ctx, transport, strings.TrimPrefix(server.URL, "https://"),
		"example.com:443", routeProbe{login: "user", password: "pass"})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	if _, err := io.WriteString(tunnel, "echo"); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err := io.ReadFull(tunnel, data); err != nil || string(data) != "echo" {
		t.Fatalf("CONNECT did not exchange traffic: %q, %v", data, err)
	}
	if destination := <-seen; destination != "example.com:443" {
		t.Fatalf("wrong CONNECT destination: %q", destination)
	}
}

func TestManagedProbeAgainstProfile(t *testing.T) {
	file := os.Getenv("MANAGED_PROBE_PROFILE")
	if file == "" {
		t.Skip("set MANAGED_PROBE_PROFILE to a private NaiveProxy profile file")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("could not read the probe profile")
	}
	profile, err := url.Parse(strings.TrimSpace(string(data)))
	if err != nil || profile.Scheme != "naive+https" || profile.User == nil {
		t.Fatal("expected a NaiveProxy HTTPS profile")
	}
	password, ok := profile.User.Password()
	if !ok {
		t.Fatal("probe profile has no password")
	}
	port := uint64(443)
	if profile.Port() != "" {
		port, err = strconv.ParseUint(profile.Port(), 10, 16)
		if err != nil || port == 0 {
			t.Fatal("probe profile has an invalid port")
		}
	}
	addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", profile.Hostname())
	if err != nil || len(addresses) == 0 {
		t.Fatal("could not resolve the public entry")
	}
	name := profile.Query().Get("sni")
	if name == "" {
		name = profile.Hostname()
	}
	target := netip.AddrPortFrom(addresses[0].Unmap(), uint16(port))
	probe := routeProbe{login: profile.User.Username(), password: password}
	if err := new(relayEnrollment).verifyRouteTraffic(t.Context(), name, target, probe); err != nil {
		t.Fatal(err)
	}
}

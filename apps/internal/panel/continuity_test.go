package panel

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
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

// TestPublishedProfileContinuity keeps one authenticated TCP stream open
// until the operator or fixture has completed certificate rotation.
func TestPublishedProfileContinuity(t *testing.T) {
	raw, target := os.Getenv("OREM_TEST_PROFILE"), os.Getenv("OREM_TEST_CONTINUITY_TARGET")
	if raw == "" || target == "" {
		t.Skip("requires an isolated or operator-owned echo endpoint")
	}
	link, err := url.Parse(raw)
	if err != nil {
		t.Fatal("invalid profile")
	}
	port, err := strconv.ParseUint(link.Port(), 10, 16)
	if err != nil {
		t.Fatal("invalid profile port")
	}
	addresses, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", link.Hostname())
	if err != nil || len(addresses) == 0 {
		t.Fatal("could not resolve profile entry")
	}
	entry := netip.AddrPortFrom(addresses[0].Unmap(), uint16(port))
	destination, err := netip.ParseAddrPort(target)
	if err != nil || !destination.Addr().Is4() {
		t.Fatal("echo endpoint must be IPv4")
	}
	host := link.Query().Get("sni")
	if host == "" {
		host = link.Hostname()
	}
	ready, done := os.Getenv("OREM_TEST_CONTINUITY_READY"), os.Getenv("OREM_TEST_CONTINUITY_DONE")
	timeout := 5 * time.Minute
	if done == "" {
		timeout = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	protocol := stackstate.Protocol(link.Scheme)
	var conn net.Conn
	if protocol == stackstate.Naive {
		transport, err := (&relayEnrollment{probeCA: os.Getenv("SSL_CERT_FILE")}).routeProbeTransport(entry.String())
		if err != nil {
			t.Fatal(err)
		}
		defer transport.CloseIdleConnections()
		password, _ := link.User.Password()
		conn, err = openProbeTunnel(ctx, transport, host, target, routeProbe{login: link.User.Username(), password: password})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		plan := stackstate.ProtocolProfiles{RealityPort: entry.Port(), TrojanPort: entry.Port(), HysteriaPort: entry.Port(), RealityPublic: link.Query().Get("pbk"), ShortID: link.Query().Get("sid")}
		var pins []string
		if pin := os.Getenv("OREM_TEST_PUBLIC_KEY_PIN"); pin != "" && protocol != stackstate.VLESS {
			pins = []string{pin}
		}
		local, closeClient, err := health.StartClient(ctx, os.Getenv("SSL_CERT_FILE"), host, entry.Addr(), plan, protocol, link.User.Username(), pins)
		if err != nil {
			t.Fatal(err)
		}
		defer closeClient()
		addr := destination.Addr().As4()
		socksTarget := binary.BigEndian.AppendUint16(append([]byte{1}, addr[:]...), destination.Port())
		conn, _, err = health.SOCKSRequest(ctx, local, 1, socksTarget)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer conn.Close()
	if name := os.Getenv("OREM_TEST_CONTINUITY_SERVER_NAME"); name != "" {
		secured := tls.Client(conn, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
		if err := secured.HandshakeContext(ctx); err != nil {
			t.Fatal("echo TLS handshake failed", err)
		}
		conn = secured
	}
	for i := uint64(0); ; i++ {
		message := binary.BigEndian.AppendUint64(nil, i)
		if _, err := conn.Write(message); err != nil {
			t.Fatal("existing stream terminated", err)
		}
		var response [8]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil || binary.BigEndian.Uint64(response[:]) != i {
			t.Fatal("existing stream stopped returning data")
		}
		if i == 0 && ready != "" {
			if err := os.WriteFile(ready, []byte("ready\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if done == "" {
			return
		}
		if _, err := os.Stat(done); err == nil {
			t.Logf("%d exchanges on one uninterrupted stream", i+1)
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("certificate rotation did not complete before timeout")
		case <-time.After(time.Second):
		}
	}
}

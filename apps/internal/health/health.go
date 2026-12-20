// Package health verifies authenticated traffic through published routes.
package health

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func VerifyProtocol(ctx context.Context, ca, host string, entry netip.Addr, profiles stackstate.ProtocolProfiles, protocol stackstate.Protocol, secret string) error {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	local, closeClient, err := StartClient(ctx, ca, host, entry, profiles, protocol, secret, nil)
	if err != nil {
		return err
	}
	defer closeClient()
	tcp, _, err := SOCKSRequest(ctx, local, 1, []byte{3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 1, 187})
	if err != nil {
		return fmt.Errorf("HTTPS connection: %w", err)
	}
	err = HTTPS(ctx, tcp)
	tcp.Close()
	if err != nil {
		return fmt.Errorf("HTTPS traffic: %w", err)
	}
	control, relay, err := SOCKSRequest(ctx, local, 3, []byte{1, 0, 0, 0, 0, 0, 0})
	if err != nil {
		return fmt.Errorf("UDP association: %w", err)
	}
	defer control.Close()
	socket, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(relay))
	if err != nil {
		return err
	}
	defer socket.Close()
	deadline, _ := ctx.Deadline()
	socket.SetDeadline(deadline)
	query := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if _, err = rand.Read(query[:2]); err != nil {
		return err
	}
	frame := append([]byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 53}, query...)
	if _, err = socket.Write(frame); err != nil {
		return err
	}
	var packet [4096]byte
	n, err := socket.Read(packet[:])
	if err != nil {
		return fmt.Errorf("UDP DNS: %w", err)
	}
	if n < 22 || packet[3] != 1 || packet[10] != query[0] || packet[11] != query[1] || packet[12]&0x80 == 0 || packet[13]&15 != 0 || binary.BigEndian.Uint16(packet[16:18]) == 0 {
		return errors.New("invalid UDP DNS response")
	}
	return checkPrivateDestination(ctx, local)
}

func StartClient(ctx context.Context, ca, host string, entry netip.Addr, profiles stackstate.ProtocolProfiles, protocol stackstate.Protocol, secret string, pins []string) (netip.AddrPort, func(), error) {
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	local := reserved.Addr().(*net.TCPAddr).AddrPort()
	reserved.Close()
	tls := probeTLS{Enabled: true, ServerName: host, CertificatePath: ca, PublicKeySHA256: pins}
	if len(pins) > 0 {
		tls.CertificatePath = ""
	}
	outbound := probeOutbound{Type: protocol, Server: entry.String(), TLS: tls}
	switch protocol {
	case stackstate.VLESS:
		outbound.TLS.CertificatePath = ""
		outbound.TLS.UTLS = &probeFingerprint{Enabled: true, Fingerprint: "chrome"}
		outbound.TLS.Reality = &probeReality{Enabled: true, PublicKey: profiles.RealityPublic, ShortID: profiles.ShortID}
		outbound.ServerPort = profiles.RealityPort
		outbound.UUID = secret
		outbound.Flow = "xtls-rprx-vision"
	case stackstate.Trojan:
		outbound.ServerPort = profiles.TrojanPort
		outbound.Password = secret
	case stackstate.Hysteria2:
		outbound.ServerPort = profiles.HysteriaPort
		outbound.Password = secret
	}
	config := probeClient{Log: map[string]string{"level": "warn"}, Inbounds: []probeInbound{{Type: "socks", Listen: "127.0.0.1", ListenPort: local.Port()}}, Outbounds: []probeOutbound{outbound}}
	raw, err := json.Marshal(config)
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	dir, err := os.MkdirTemp("", "orem-probe-")
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	path := filepath.Join(dir, "client.json")
	if err = nodepolicy.WritePrivate(path, raw); err != nil {
		_ = os.RemoveAll(dir)
		return netip.AddrPort{}, nil, err
	}
	executable := os.Getenv("OREM_PROBE_BIN")
	if executable == "" {
		executable = "orem-probe"
	}
	cmd := exec.CommandContext(ctx, executable, "run", "-c", path)
	// The configuration contains a short-lived secret. Do not retain client logs.
	if err = cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return netip.AddrPort{}, nil, errors.New("protocol probe executable unavailable")
	}
	closeClient := func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = os.RemoveAll(dir) }
	for {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", local.String())
		if err == nil {
			conn.Close()
			break
		}
		select {
		case <-ctx.Done():
			closeClient()
			return netip.AddrPort{}, nil, errors.New("client did not start")
		case <-time.After(100 * time.Millisecond):
		}
	}
	return local, closeClient, nil
}

func SOCKSRequest(ctx context.Context, local netip.AddrPort, command byte, target []byte) (net.Conn, netip.AddrPort, error) {
	var result netip.AddrPort
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", local.String())
	if err != nil {
		return nil, result, err
	}
	success := false
	defer func() {
		if !success {
			conn.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if _, err = conn.Write([]byte{5, 1, 0}); err != nil {
		return nil, result, err
	}
	var response [4]byte
	if _, err = io.ReadFull(conn, response[:2]); err != nil || response[0] != 5 || response[1] != 0 {
		return nil, result, errors.New("SOCKS negotiation failed")
	}
	if _, err = conn.Write(append([]byte{5, command, 0}, target...)); err != nil {
		return nil, result, err
	}
	if _, err = io.ReadFull(conn, response[:]); err != nil || response[0] != 5 || response[1] != 0 {
		return nil, result, fmt.Errorf("SOCKS request rejected (%d)", response[1])
	}
	switch response[3] {
	case 1:
		var addr [6]byte
		if _, err = io.ReadFull(conn, addr[:]); err != nil {
			return nil, result, err
		}
		host := netip.AddrFrom4([4]byte(addr[:4]))
		if host.IsUnspecified() {
			host = local.Addr()
		}
		result = netip.AddrPortFrom(host, binary.BigEndian.Uint16(addr[4:]))
	case 4:
		var addr [18]byte
		if _, err = io.ReadFull(conn, addr[:]); err != nil {
			return nil, result, err
		}
		host := netip.AddrFrom16([16]byte(addr[:16]))
		if host.IsUnspecified() {
			host = local.Addr()
		}
		result = netip.AddrPortFrom(host, binary.BigEndian.Uint16(addr[16:]))
	default:
		return nil, result, errors.New("unsupported SOCKS response address")
	}
	success = true
	return conn, result, nil
}

// Sing-box is used solely as a private probe client. Its schema has no panel state.
type probeClient struct {
	Log       map[string]string `json:"log"`
	Inbounds  []probeInbound    `json:"inbounds"`
	Outbounds []probeOutbound   `json:"outbounds"`
}
type probeInbound struct {
	Type       string `json:"type"`
	Listen     string `json:"listen"`
	ListenPort uint16 `json:"listen_port"`
}
type probeOutbound struct {
	Type       stackstate.Protocol `json:"type"`
	Server     string              `json:"server"`
	ServerPort uint16              `json:"server_port"`
	TLS        probeTLS            `json:"tls"`
	UUID       string              `json:"uuid,omitempty"`
	Flow       string              `json:"flow,omitempty"`
	Password   string              `json:"password,omitempty"`
}
type probeTLS struct {
	Enabled         bool              `json:"enabled"`
	ServerName      string            `json:"server_name"`
	CertificatePath string            `json:"certificate_path,omitempty"`
	PublicKeySHA256 []string          `json:"certificate_public_key_sha256,omitempty"`
	UTLS            *probeFingerprint `json:"utls,omitempty"`
	Reality         *probeReality     `json:"reality,omitempty"`
}
type probeFingerprint struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint"`
}
type probeReality struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key"`
	ShortID   string `json:"short_id"`
}

// A proxy user must not be able to reach the exit's loopback control services.
func checkPrivateDestination(ctx context.Context, local netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	conn, _, err := SOCKSRequest(ctx, local, 1, []byte{1, 127, 0, 0, 1, 31, 145})
	if err != nil {
		return nil
	}
	defer conn.Close()
	if _, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return nil
	}
	var first [1]byte
	if n, _ := conn.Read(first[:]); n > 0 {
		return errors.New("proxy can reach a private exit control service")
	}
	return nil
}
func HTTPS(ctx context.Context, tunnel net.Conn) error {
	conn := tls.Client(tunnel, &tls.Config{ServerName: "example.com", MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}
	if _, err := io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("unexpected HTTPS response")
	}
	return nil
}

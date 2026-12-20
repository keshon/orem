package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type routeProbe struct {
	login    string
	password string
	registry string
}

func (p *panel) stageLocalRouteProbe(route string, probe routeProbe) (func(), error) {
	dir := filepath.Join(p.root, ".state", "relay-probes")
	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return nil, errors.New("could not create the local probe directory")
	}
	path := filepath.Join(dir, route)
	p.mu.Lock()
	defer p.mu.Unlock()
	info, err := os.Stat(path)
	if err == nil && time.Since(info.ModTime()) > time.Minute {
		err = os.Remove(path)
		if err != nil {
			return nil, errors.New("could not clear the expired route probe")
		}
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, errors.New("a probe for this route is already in progress")
	}
	err = file.Close()
	if err == nil {
		err = nodepolicy.WritePrivate(path, []byte(probe.registry))
	}
	if err != nil {
		os.Remove(path)
		return nil, errors.New("could not publish the temporary probe account")
	}
	return func() { os.Remove(path) }, nil
}

func newRouteProbe(route string) (routeProbe, error) {
	var secret [40]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return routeProbe{}, err
	}
	login := "u" + hex.EncodeToString(secret[:8])
	password := hex.EncodeToString(secret[8:])
	return routeProbe{
		login: login, password: password,
		registry: "probe-" + login + ":" + login + ":" + password + ":enabled:::" + route + "\n",
	}, nil
}

func (e *relayEnrollment) verifyRouteTraffic(ctx context.Context, host string, endpoint netip.AddrPort, probe routeProbe) error {
	_, err := e.measureRouteTraffic(ctx, host, endpoint, probe)
	return err
}

func (e *relayEnrollment) measureRouteTraffic(ctx context.Context, host string, endpoint netip.AddrPort, probe routeProbe) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	transport, err := e.routeProbeTransport(endpoint.String())
	if err != nil {
		return 0, err
	}
	defer transport.CloseIdleConnections()

	start := time.Now()
	https, err := openProbeTunnel(ctx, transport, host, "example.com:443", probe)
	if err != nil {
		return 0, errors.New("HTTPS tunnel check failed at the public entry")
	}
	err = probeHTTPS(ctx, https)
	https.Close()
	if err != nil {
		return 0, errors.New("HTTPS traffic did not pass through the new route")
	}

	elapsed := time.Since(start)
	udp, err := openProbeTunnel(ctx, transport, host, "sp.v2.udp-over-tcp.arpa:0", probe)
	if err != nil {
		return elapsed, errors.New("UoT tunnel check failed at the public entry")
	}
	defer udp.Close()
	if err := probeDNS(udp); err != nil {
		return elapsed, errors.New("UoT did not return a DNS response through the new route")
	}
	return elapsed, nil
}

func (e *relayEnrollment) routeProbeTransport(endpoint string) (*http.Transport, error) {
	dialer := net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, endpoint)
		},
		ForceAttemptHTTP2: true,
	}
	if e != nil && e.probeCA != "" {
		pem, err := os.ReadFile(e.probeCA)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("could not load the relay verification CA")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return transport, nil
}

// probeTunnel presents a CONNECT stream to crypto/tls. The request context
// bounds I/O in both directions.
type probeTunnel struct {
	read  io.ReadCloser
	write *io.PipeWriter
}

func (t *probeTunnel) Read(buf []byte) (int, error)  { return t.read.Read(buf) }
func (t *probeTunnel) Write(buf []byte) (int, error) { return t.write.Write(buf) }
func (t *probeTunnel) Close() error {
	t.write.Close()
	return t.read.Close()
}
func (t *probeTunnel) LocalAddr() net.Addr              { return nil }
func (t *probeTunnel) RemoteAddr() net.Addr             { return nil }
func (t *probeTunnel) SetDeadline(time.Time) error      { return nil }
func (t *probeTunnel) SetReadDeadline(time.Time) error  { return nil }
func (t *probeTunnel) SetWriteDeadline(time.Time) error { return nil }

func openProbeTunnel(ctx context.Context, transport *http.Transport, host, destination string, probe routeProbe) (*probeTunnel, error) {
	read, write := io.Pipe()
	request, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+host, read)
	if err != nil {
		write.Close()
		read.Close()
		return nil, err
	}
	request.Host = destination
	request.SetBasicAuth(probe.login, probe.password)
	request.Header.Set("Proxy-Authorization", request.Header.Get("Authorization"))
	request.Header.Del("Authorization")
	response, err := transport.RoundTrip(request)
	if err != nil {
		write.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK || response.ProtoMajor != 2 || response.Header.Get("Padding") == "" {
		write.Close()
		response.Body.Close()
		return nil, errors.New("entry did not open an authenticated HTTP/2 tunnel")
	}
	return &probeTunnel{read: response.Body, write: write}, nil
}

func probeHTTPS(ctx context.Context, tunnel net.Conn) error {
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

func probeDNS(tunnel io.ReadWriter) error {
	// UoT v2 connected IPv4 request for a DNS query to 1.1.1.1:53.
	query := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if _, err := rand.Read(query[:2]); err != nil {
		return err
	}
	frame := []byte{1, 1, 1, 1, 1, 1, 0, 53}
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(query)))
	if _, err := tunnel.Write(append(frame, query...)); err != nil {
		return err
	}
	var size [2]byte
	if _, err := io.ReadFull(tunnel, size[:]); err != nil {
		return err
	}
	length := int(binary.BigEndian.Uint16(size[:]))
	if length < 12 {
		return errors.New("invalid DNS response length")
	}
	response := make([]byte, length)
	if _, err := io.ReadFull(tunnel, response); err != nil {
		return err
	}
	if response[0] != query[0] || response[1] != query[1] || response[2]&0x80 == 0 ||
		response[3]&0x0f != 0 || binary.BigEndian.Uint16(response[6:8]) == 0 {
		return errors.New("invalid DNS response")
	}
	return nil
}

// Package relay carries client traffic across managed route listeners.
package relay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/keshon/orem/apps/internal/gateway"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/alerts"
	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
)

const connectTimeout = 8 * time.Second

func Run(args []string) error {
	flags := flag.NewFlagSet("relay", flag.ContinueOnError)
	mode := flags.String("mode", "", "entry, managed, exit, gateway, issuer, enroll, renew-gateway, gateway-renewal, renewal-alert-test, or udp-transit")
	listen := flags.String("listen", "", "listener address")
	target := flags.String("target", "", "fixed upstream address")
	cert := flags.String("cert", "", "TLS certificate PEM")
	key := flags.String("key", "", "TLS private key PEM")
	ca := flags.String("ca", "", "peer CA certificate PEM")
	serverName := flags.String("server-name", "", "exit certificate DNS name (entry mode)")
	peerKey := flags.String("peer-key-sha256", "", "hex SHA-256 of the entry public key DER (exit mode)")
	limit := flags.Int("max-connections", 256, "maximum simultaneous connections or datagram sessions")
	state := flags.String("state", "", "enrollment state directory")
	gatewayInterval := flags.Duration("gateway-check-interval", gateway.CheckInterval, "time between gateway certificate checks")
	rotationOverlap := flags.Duration("rotation-overlap", gateway.RotationOverlap, "minimum CA overlap after switching the signer")
	rotation := flags.String("rotation-state", "", "private CA rotation exchange directory")
	observations := flags.String("relay-observations", "", "directory for authenticated relay certificate observations")
	route := flags.String("route", "", "enrolled route ID (entry mode)")
	url := flags.String("enrollment-url", "", "HTTPS enrollment endpoint (enroll mode)")
	roots := flags.String("enrollment-ca", "", "optional HTTPS trust root (enroll mode)")
	renewal := flags.String("renewal-url", "", "HTTPS renewal endpoint (enrolled entry mode)")
	renewInterval := flags.Duration("renew-interval", time.Hour, "time between certificate renewal checks")
	lifetime := flags.Duration("certificate-lifetime", 90*24*time.Hour, "certificate lifetime (issuer mode)")
	reloadInterval := flags.Duration("tls-reload-interval", 15*time.Second, "certificate and CA file check interval")
	signerCert := flags.String("signer-cert", "", "local issuer certificate (renew-gateway mode)")
	signerKey := flags.String("signer-key", "", "local issuer private key (renew-gateway mode)")
	activeSigner := flags.String("active-signer", "", "optional atomic PEM containing the active CA certificate and key")
	exitPolicy := flags.String("exit-policy-state", "", "managed exit state authorizing relay control")
	policyNode := flags.String("exit-policy-node", "", "expected policy node ID")
	policyKey := flags.String("exit-policy-key", "", "pinned hex Ed25519 public key")
	policyKeyFile := flags.String("exit-policy-key-file", "", "file containing the pinned hex Ed25519 public key")
	policyUnified := flags.Bool("exit-policy-unified", false, "read the committed unified node policy")
	force := flags.Bool("force-renew", false, "renew a gateway certificate immediately (rotation)")
	err := flags.Parse(args)
	if err != nil {
		return err
	}

	store := enrollment.Store(*state)
	signer := gateway.Signer{Cert: *signerCert, Key: *signerKey, Active: *activeSigner}
	switch *mode {
	case "udp-transit":
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		return runDatagram(ctx, *listen, *target, *limit)
	case "gateway-renewal":
		if *gatewayInterval <= 0 || *rotationOverlap <= 0 {
			return errors.New("gateway check interval and CA rollback window must be positive")
		}
		gateway.RunRenewal(*cert, *key, signer, *serverName, *lifetime, store, *observations, *rotation, *gatewayInterval, *rotationOverlap)
		return nil
	case "renewal-alert-test":
		if os.Getenv("SMTP_URL") == "" && os.Getenv("TELEGRAM_TOKEN") == "" {
			return errors.New("no renewal alert channels configured")
		}
		return alerts.Send(context.Background(), "NaiveProxy gateway renewal test")
	case "renew-gateway":
		return gateway.Renew(*cert, *key, signer, *serverName, *lifetime, *force)
	case "issuer":
		policy, err := nodepolicy.LoadInstalledPolicy(*exitPolicy, *policyNode, *policyKey, *policyKeyFile, *policyUnified)
		if err != nil {
			return err
		}
		return gateway.ServeIssuer(*listen, gateway.Signer{Cert: *cert, Key: *key, Active: *activeSigner}, store, *lifetime, *rotation, policy)
	case "managed":
		if *limit < 1 || os.Getenv("NODE_POLICY_URL") == "" || os.Getenv("NODE_POLICY_LISTEN_PORTS") == "" {
			return errors.New("managed mode requires a policy source, explicit listener ports and a positive connection limit")
		}
		upstream := new(atomic.Pointer[string])
		upstream.Store(new(string))
		stop, err := startRelayPolicy(*mode, *route, *roots, nil, upstream, nil, make(chan struct{}, *limit))
		if err != nil {
			return err
		}
		defer stop()
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		<-ctx.Done()
		return nil
	case "enroll":
		return enroll(*url, *roots, *route, *state, os.Stdin)
	}
	if *listen == "" || *target == "" || *limit < 1 || *reloadInterval < time.Second {
		return errors.New("listen, target and a positive connection limit are required")
	}
	if (*route != "" && (*mode != "entry" || !enrollment.ValidRoute(*route))) ||
		(*mode == "gateway" && *state == "") {
		return errors.New("gateway requires enrollment state and only entry accepts a route ID")
	}
	config, err := relayTLS(*mode, *cert, *key, *ca, *serverName, *peerKey)
	if err != nil {
		return err
	}
	if *renewal != "" && (*mode != "entry" || *route == "" || *renewInterval < time.Second) {
		return errors.New("renewal requires an enrolled entry and a positive check interval")
	}

	active := new(atomic.Pointer[tls.Config])
	if *mode == "gateway" {
		config.NextProtos = []string{streamALPN}
	}
	active.Store(config)
	upstream := new(atomic.Pointer[string])
	upstream.Store(target)
	if *renewal != "" {
		err = startRenewal(context.Background(), config, active, *route, upstream, *cert, *key, *ca, *renewal, *roots, *renewInterval)
		if err != nil {
			return err
		}
	}
	if *mode == "entry" || *mode == "gateway" {
		go reloadTLS(context.Background(), active, *mode, *cert, *key, *ca, *reloadInterval)
	}
	prepared := new(atomic.Pointer[relayPaths])
	slots := make(chan struct{}, *limit)
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	stopPolicy, err := startRelayPolicy(*mode, *route, *roots, active, upstream, prepared, slots)
	if err != nil {
		return err
	}
	defer stopPolicy()
	relay := tcpRelay{exit: *mode != "entry", upstream: upstream, tls: active, route: *route, prepared: prepared}
	if *mode == "gateway" {
		relay.store = store
		relay.policy, err = nodepolicy.LoadInstalledPolicy(*exitPolicy, *policyNode, *policyKey, *policyKeyFile, *policyUnified)
		if err != nil {
			return err
		}
		if *observations != "" {
			relay.observations = gateway.NewObservations(*observations)
		}
	}
	return relay.serve(listener, slots)
}

func relayTLS(mode, certPath, keyPath, caPath, serverName, peerKey string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading local TLS identity: %w", err)
	}
	roots, err := loadRoots(caPath)
	if err != nil {
		return nil, fmt.Errorf("reading peer CA: %w", err)
	}

	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	switch mode {
	case "entry":
		if serverName == "" || peerKey != "" {
			return nil, errors.New("entry requires a server name and no peer key")
		}
		config.RootCAs = roots
		config.ServerName = serverName
	case "gateway":
		config.NextProtos = []string{streamALPN}
		if serverName != "" || peerKey != "" {
			return nil, errors.New("gateway uses the enrolled peer registry")
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = roots
		config.SessionTicketsDisabled = true
	case "exit":
		pin, err := hex.DecodeString(peerKey)
		if err != nil || len(pin) != sha256.Size || serverName != "" {
			return nil, errors.New("exit requires a SHA-256 peer key and no server name")
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = roots
		config.SessionTicketsDisabled = true
		config.VerifyConnection = func(state tls.ConnectionState) error {
			digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
				return errors.New("entry key is not assigned to this ingress")
			}
			return nil
		}
	default:
		return nil, errors.New("invalid relay mode")
	}
	return config, nil
}

type tcpRelay struct {
	exit         bool
	upstream     *atomic.Pointer[string]
	prepared     *atomic.Pointer[relayPaths]
	tls          *atomic.Pointer[tls.Config]
	route        string
	store        enrollment.Store
	observations *gateway.Observations
	service      nodepolicy.StreamService
	policy       nodepolicy.InstalledPolicy
}

func (r tcpRelay) serve(listener net.Listener, slots chan struct{}) error {
	if r.exit && r.policy.Dir != "" {
		listener = &gatewayPeerListener{Listener: listener, policy: r.policy}
	}
	return transport.ServeTCP(listener, slots, r.forward)
}

func (r tcpRelay) forward(front net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	config := r.tls.Load()
	target := *r.upstream.Load()
	if !r.exit && r.prepared != nil {
		paths := r.prepared.Load()
		if paths != nil {
			replay, name, _ := clientHello(ctx, front)
			front = replay
			if candidate := (*paths)[name]; candidate != nil {
				target, config = candidate.upstream, candidate.tls.Load()
			}
		}
	}
	var route string
	service := r.service
	if r.exit {
		incoming := tls.Server(front, config)
		err := incoming.HandshakeContext(ctx)
		if err != nil {
			return
		}
		front = incoming
		if incoming.ConnectionState().NegotiatedProtocol == streamALPN {
			service = nodepolicy.StreamNaive
		}
		if r.store != "" {
			route = r.readRoute(incoming, config.Certificates[0].Leaf)
			if route == "" {
				return
			}
		}
		if service != 0 {
			var selected [1]byte
			incoming.SetReadDeadline(time.Now().Add(connectTimeout))
			_, err = io.ReadFull(incoming, selected[:])
			incoming.SetReadDeadline(time.Time{})
			if err != nil {
				return
			}
			service = nodepolicy.StreamService(selected[0])
			target, err = r.streamTarget(route, service)
			if err != nil {
				return
			}
		}
	}

	dialer := net.Dialer{Timeout: connectTimeout}
	var upstream net.Conn
	var err error
	if r.exit {
		upstream, err = dialer.DialContext(ctx, "tcp", target)
	} else if service != 0 {
		upstream, err = dialStream(ctx, target, config, r.route, service)
	} else {
		tlsDialer := tls.Dialer{NetDialer: &dialer, Config: config}
		upstream, err = tlsDialer.DialContext(ctx, "tcp", target)
	}
	if err != nil {
		return
	}
	defer upstream.Close()
	if service != 0 && r.exit && service != nodepolicy.StreamNaive {
		route = ""
	}
	if (r.exit || service == 0) && !prepareStream(upstream, r.route, route) {
		return
	}
	if r.exit && service != 0 {
		front.SetWriteDeadline(time.Now().Add(connectTimeout))
		_, err = front.Write([]byte{0})
		front.SetWriteDeadline(time.Time{})
		if err != nil {
			return
		}
	}
	cancel()

	transport.ProxyTCP(front, upstream)
}

func (r tcpRelay) readRoute(conn *tls.Conn, gateway *x509.Certificate) string {
	conn.SetReadDeadline(time.Now().Add(connectTimeout))
	defer conn.SetReadDeadline(time.Time{})
	var size [1]byte
	_, err := io.ReadFull(conn, size[:])
	if err != nil || size[0] == 0 || size[0] > 32 {
		return ""
	}
	name := make([]byte, size[0])
	_, err = io.ReadFull(conn, name)
	if err != nil {
		return ""
	}
	route := string(name)
	cert := conn.ConnectionState().PeerCertificates[0]
	if enrollment.CertificateRoute(cert) != route || !r.store.Check(route, cert.RawSubjectPublicKeyInfo) {
		return ""
	}
	if r.observations != nil {
		r.observations.Record(route, cert, gateway)
	}
	return route
}

func prepareStream(upstream net.Conn, entryRoute, gatewayRoute string) bool {
	upstream.SetWriteDeadline(time.Now().Add(connectTimeout))
	defer upstream.SetWriteDeadline(time.Time{})
	switch {
	case entryRoute != "":
		_, err := upstream.Write(append([]byte{byte(len(entryRoute))}, entryRoute...))
		return err == nil
	case gatewayRoute != "":
		_, err := fmt.Fprintf(upstream, "PROXY TCP6 %s ::1 1 1\r\n", enrollment.Address(gatewayRoute))
		return err == nil
	default:
		return true
	}
}

const streamALPN = "orem-stream/1"

// streamTarget accepts only locally configured services, never a remote dial address.
func (r tcpRelay) streamTarget(route string, service nodepolicy.StreamService) (string, error) {
	if !service.Valid() || route == "" {
		return "", errors.New("invalid stream service")
	}
	if service == nodepolicy.StreamNaive {
		return *r.upstream.Load(), nil
	}
	policy, err := r.policy.Read()
	if err != nil {
		return "", err
	}
	for _, engine := range policy.Engines {
		if engine.Route != route {
			continue
		}
		port := engine.RealityPort
		if service == nodepolicy.StreamTrojan {
			port = engine.TrojanPort
		}
		if port == 0 {
			break
		}
		address := netip.MustParseAddr("127.0.0.1")
		if !engine.LoopbackTCP {
			address = engine.Bind
			if !address.IsValid() && policy.Links != nil {
				address = policy.Links.Address
			}
		}
		if !address.IsValid() {
			break
		}
		return netip.AddrPortFrom(address, port).String(), nil
	}
	return "", errors.New("stream service is not assigned to this route")
}

// dialStream completes route/service authorization before exposing the stream.
func dialStream(ctx context.Context, target string, config *tls.Config, route string, service nodepolicy.StreamService) (net.Conn, error) {
	if !enrollment.ValidRoute(route) || !service.Valid() {
		return nil, errors.New("invalid stream request")
	}
	config = config.Clone()
	config.NextProtos = []string{streamALPN}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: connectTimeout}, Config: config}
	raw, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	conn := raw.(*tls.Conn)
	ready := false
	defer func() {
		if !ready {
			conn.Close()
		}
	}()
	if conn.ConnectionState().NegotiatedProtocol != streamALPN {
		return nil, errors.New("gateway does not support stream services")
	}
	conn.SetDeadline(time.Now().Add(connectTimeout))
	if !prepareStream(conn, route, "") {
		return nil, errors.New("write stream route")
	}
	_, err = conn.Write([]byte{byte(service)})
	if err != nil {
		return nil, err
	}
	var ack [1]byte
	_, err = io.ReadFull(conn, ack[:])
	if err != nil || ack[0] != 0 {
		return nil, errors.New("gateway rejected stream service")
	}
	conn.SetDeadline(time.Time{})
	ready = true
	return conn, nil
}

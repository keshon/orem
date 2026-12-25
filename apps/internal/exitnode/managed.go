package exitnode

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/keshon/orem/apps/internal/gateway"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/certificates"
	"github.com/keshon/orem/apps/internal/engines"
	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
	"github.com/keshon/orem/apps/internal/telemetry"
)

// Managed owns the local exit processes for the lifetime of a node agent.
type Managed struct {
	registration nodes.Registration
	assets       string
	cancel       context.CancelFunc
	done         sync.WaitGroup
	started      bool
	entry        ingress.Config
	engines      engines.Routes
	traffic      *telemetry.Ledger
	certificate  *certificates.Source
}

func NewManaged(registration nodes.Registration, assets string, cancel context.CancelFunc) *Managed {
	return &Managed{registration: registration, assets: assets, cancel: cancel}
}

func (m *Managed) Close() error {
	m.cancel()
	m.done.Wait()
	m.engines.Close()
	return nil
}

func (m *Managed) prepare(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	if err := m.Start(ctx, address); err != nil {
		return err
	}
	m.startTraffic(ctx)
	if len(policy.Engines) > 0 {
		if err := m.certificate.Refresh(); err != nil {
			return err
		}
	}
	if m.engines.Config.State == "" {
		m.engines.Config = engines.Config{
			Assets:      m.assets,
			State:       m.registration.StateDir,
			Host:        m.registration.ExitHost,
			Certificate: m.certificate.Path(),
			Fallback:    "127.0.0.1:9445",
			WebFallback: "127.0.0.1:9446",
		}
	}
	return nil
}

func (m *Managed) Prepare(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	if err := m.prepare(ctx, address, policy); err != nil {
		return err
	}
	if m.traffic != nil {
		m.collectTraffic(ctx, m.traffic)
	}
	return m.engines.Prepare(ctx, address, policy)
}

func (m *Managed) Reconcile(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	err := m.prepare(ctx, address, policy)
	if m.engines.Config.State == "" {
		return err
	}
	return errors.Join(err, m.engines.Reconcile(ctx, address, policy))
}

func (m *Managed) Commit(policy nodepolicy.Snapshot) {
	m.engines.Commit(policy)
}

func (m *Managed) Start(ctx context.Context, address netip.Addr) error {
	if m.started {
		return m.ready(ctx, address)
	}
	err := ctx.Err()
	if err != nil {
		return err
	}
	r := m.registration
	if r.Ingress == "traefik" {
		m.entry, err = ingress.Load(m.assets)
		if err != nil {
			return err
		}
	}
	dir := filepath.Join(r.StateDir, "exit")
	pki := filepath.Join(dir, "pki")
	peers := filepath.Join(dir, "peers")
	rotation := filepath.Join(dir, "rotation")
	observations := filepath.Join(dir, "observations")
	for _, path := range []string{dir, peers, rotation, observations, filepath.Join(dir, "data"), filepath.Join(dir, "config"), filepath.Join(dir, "traffic")} {
		err := os.MkdirAll(path, 0700)
		if err != nil {
			return err
		}
	}
	gatewayName := r.ExitHost
	if r.GatewayName != "" {
		gatewayName = r.GatewayName
	}
	err = gateway.EnsureIdentity(pki, gatewayName)
	if err != nil {
		return err
	}
	m.certificate = &certificates.Source{Host: r.ExitHost, TLSDir: r.TLSDir, State: r.StateDir}
	if r.TLSDir != "" {
		if err = m.certificate.Refresh(); err != nil {
			return err
		}
	}
	err = m.writeConfigs(dir)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	cert := filepath.Join(pki, "gateway.pem")
	key := filepath.Join(pki, "gateway.key")
	signer := filepath.Join(pki, "signer.pem")
	active := filepath.Join(pki, "active.pem")
	gateway := net.JoinHostPort(address.String(), strconv.Itoa(int(r.GatewayPort)))
	env := append(os.Environ(), "XDG_DATA_HOME="+filepath.Join(dir, "data"), "XDG_CONFIG_HOME="+filepath.Join(dir, "config"))
	policyArgs := []string{"-exit-policy-state", r.StateDir, "-exit-policy-node", r.ID, "-exit-policy-key", r.PublicKey, "-exit-policy-unified"}
	processes := []struct {
		name, binary string
		args         []string
	}{
		{"authorizer", filepath.Join(m.assets, "orem-auth"), append([]string{"-listen", "127.0.0.1:8081", "-registry", filepath.Join(r.StateDir, "users"), "-enrollment-state", peers}, policyArgs...)},
		{"UoT", filepath.Join(m.assets, "orem-uot"), []string{"run", "-c", filepath.Join(dir, "egress.json")}},
		{"issuer", executable, append([]string{"-mode", "issuer", "-listen", "127.0.0.1:8082", "-state", peers, "-cert", signer, "-key", signer, "-active-signer", active, "-rotation-state", rotation}, policyArgs...)},
		{"Caddy", filepath.Join(m.assets, "orem-caddy"), []string{"run", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile"}},
		{"gateway", executable, []string{"-mode", "gateway", "-listen", gateway, "-target", "127.0.0.1:9444", "-state", peers, "-cert", cert, "-key", key, "-ca", filepath.Join(pki, "ca.pem"), "-relay-observations", observations}},
		{"certificate renewal", executable, []string{"-mode", "gateway-renewal", "-server-name", gatewayName, "-cert", cert, "-key", key, "-signer-cert", signer, "-signer-key", signer, "-active-signer", active, "-state", peers, "-relay-observations", observations, "-rotation-state", rotation}},
	}
	if r.PublicGateway.IsValid() {
		public := netip.AddrPortFrom(r.PublicGateway, r.GatewayPort).String()
		processes = append(processes, struct {
			name, binary string
			args         []string
		}{"legacy public gateway", executable, []string{"-mode", "gateway", "-listen", public, "-target", "127.0.0.1:9444", "-state", peers, "-cert", cert, "-key", key, "-ca", filepath.Join(pki, "ca.pem"), "-relay-observations", observations}})
	}
	for _, process := range processes {
		m.done.Add(1)
		go m.supervise(ctx, process.name, process.binary, process.args, env, dir)
	}
	m.started = true
	m.done.Add(1)
	go m.refreshCertificates(ctx)
	return m.ready(ctx, address)
}

func (m *Managed) refreshCertificates(ctx context.Context) {
	defer m.done.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := m.certificate.Refresh(); err != nil {
				log.Printf("refresh exit TLS certificate: %v", err)
			}
		}
	}
}

func (m *Managed) supervise(ctx context.Context, name, binary string, args, env []string, dir string) {
	defer m.done.Done()
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env, cmd.Stdout, cmd.Stderr = env, os.Stdout, os.Stderr
		cmd.Dir = dir
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		err := cmd.Run()
		if ctx.Err() != nil {
			return
		}
		log.Printf("exit %s stopped (%v); retrying", name, err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (m *Managed) writeConfigs(dir string) error {
	r := m.registration
	err := os.MkdirAll(filepath.Join(dir, "traffic"), 0700)
	if err != nil {
		return err
	}
	connect, err := os.ReadFile(filepath.Join(m.assets, "connect.caddy"))
	if err != nil {
		return err
	}
	config := strings.NewReplacer("auth:8081", "127.0.0.1:8081", "uot:1080", "127.0.0.1:1080").Replace(string(connect))
	if !strings.Contains(config, "forward_proxy @uot {") {
		return errors.New("missing NaiveProxy accounting location")
	}
	config = strings.Replace(config, "forward_proxy @uot {", fmt.Sprintf("orem_accounting @authorized %q\n        forward_proxy @uot {", filepath.Join(dir, "traffic")), 1)
	err = nodepolicy.WritePrivate(filepath.Join(dir, "connect.caddy"), []byte(config))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(m.assets, "egress.json"))
	if err != nil {
		return err
	}
	var egress map[string]json.RawMessage
	err = json.Unmarshal(raw, &egress)
	if err != nil {
		return err
	}
	var inbounds []map[string]json.RawMessage
	err = json.Unmarshal(egress["inbounds"], &inbounds)
	if err != nil || len(inbounds) != 1 || string(inbounds[0]["type"]) != `"http"` || string(inbounds[0]["listen_port"]) != "1080" {
		return errors.New("unexpected UoT inbound configuration")
	}
	inbounds[0]["listen"] = json.RawMessage(`"127.0.0.1"`)
	egress["inbounds"], err = json.Marshal(inbounds)
	if err != nil {
		return err
	}
	raw, err = json.MarshalIndent(egress, "", "  ")
	if err != nil {
		return err
	}
	err = nodepolicy.WritePrivate(filepath.Join(dir, "egress.json"), raw)
	if err != nil {
		return err
	}

	// Caddy manages the public hostname once and shares that certificate across both TLS listeners.
	tlsConfig := ""
	if r.TLSDir != "" {
		tlsConfig = fmt.Sprintf("tls {\n  get_certificate orem_file %q %q\n }", r.ExitHost, filepath.Join(dir, "tls", "certificate.pem"))
	}
	publicPort := 443
	options, httpSite := "", ""
	if m.entry.Bridge != "" {
		publicPort = ingress.HTTPSPort
		options = fmt.Sprintf("http_port %d\n https_port %d\n default_bind %s", ingress.HTTPPort, ingress.HTTPSPort, m.entry.Bridge)
		httpSite = fmt.Sprintf("http://%s:%d {\n bind %s\n redir https://%s{uri}\n}\n", r.ExitHost, ingress.HTTPPort, m.entry.Bridge, r.ExitHost)
		if r.TLSDir == "" {
			// Traefik may own HTTP-01; TLS-ALPN follows the exit's SNI passthrough.
			tlsConfig = fmt.Sprintf("tls {\n  issuer acme {\n   disable_http_challenge\n   alt_tlsalpn_port %d\n  }\n }", ingress.HTTPSPort)
		}
	}
	if r.TLSDir == "" {
		options += "\n renewal_window_ratio {$OREM_TLS_RENEWAL_WINDOW:0.3333333333}\n renew_interval {$OREM_TLS_RENEW_INTERVAL:10m}"
	}
	web := "respond \"Welcome\" 200"
	if r.WebUpstream != "" {
		upstream, err := url.Parse(r.WebUpstream)
		if err != nil {
			return err
		}
		name := upstream.Hostname()
		if net.ParseIP(name) != nil {
			name = r.ExitHost
		}
		transport := ""
		if upstream.Scheme == "https" {
			transport = fmt.Sprintf("\n   transport http {\n    tls_server_name %q\n   }", name)
		}
		web = fmt.Sprintf(`@web not method CONNECT
 handle @web {
  reverse_proxy %q {
   header_up Host %q
   header_up X-Forwarded-Host %q
   header_up X-Forwarded-Proto https
   header_up -Proxy-Authorization%s
  }
 }`, r.WebUpstream, name, r.ExitHost, transport)
	}
	caddy := fmt.Sprintf(`{
 admin off
 %s
 servers 127.0.0.1:9444 {
  protocols h1 h2
  listener_wrappers {
   proxy_protocol {
    fallback_policy require
   }
   tls
  }
 }
 servers 127.0.0.1:9446 {
  protocols h1 h2c
 }
 servers {
  protocols h1 h2
 }
 log {
  exclude http.log.error
 }
}
import connect.caddy
(exit_web) {
 %s
}
(cover_web) {
 route {
  @connect method CONNECT
  respond @connect 405
  @control path /panel /panel/* /session /logout /details /setup /setup/* /users /users/* /operations/* /subscriptions /subscriptions/* /exit-policy /exit-policy/* /relay-enroll /relay-renew /.well-known/naive-relay-control /.well-known/naive-relay-control/* /.well-known/naive-relay-ready
  respond @control 404
  import exit_web
 }
}
:%d, %s {
 %s
 import naive_connect direct
 handle /relay-enroll {
  reverse_proxy 127.0.0.1:8082 {
   rewrite /enroll
  }
 }
 handle /relay-renew {
  reverse_proxy 127.0.0.1:8082 {
   rewrite /renew
  }
 }
 handle_path /.well-known/naive-relay-control/* {
  reverse_proxy 127.0.0.1:8082
 }
 import exit_web
}
https://:9444, https://%s:9444 {
 bind 127.0.0.1
 %s
 import naive_connect enrolled:{remote_host}
 handle /.well-known/naive-relay-ready {
  reverse_proxy 127.0.0.1:8081 {
   rewrite /relay-ready
   header_up X-Naive-Ingress enrolled:{remote_host}
  }
 }
 respond 404
}
https://:9445, https://%s:9445 {
 bind 127.0.0.1
 %s
 import cover_web
}
http://:9446 {
 bind 127.0.0.1
 import cover_web
}
 %s
`, options, web, publicPort, r.ExitHost, tlsConfig, r.ExitHost, tlsConfig, r.ExitHost, tlsConfig, httpSite)
	return nodepolicy.WritePrivate(filepath.Join(dir, "Caddyfile"), []byte(caddy))
}

// Wait for the owned gateway and engine sockets before acknowledgement.
func (m *Managed) ready(ctx context.Context, address netip.Addr) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoints := []string{"127.0.0.1:8081", "127.0.0.1:8082", "127.0.0.1:1080", m.entry.TLSAddress(), "127.0.0.1:9444", "127.0.0.1:9445", "127.0.0.1:9446", net.JoinHostPort(address.String(), strconv.Itoa(int(m.registration.GatewayPort)))}
	if m.registration.PublicGateway.IsValid() {
		endpoints = append(endpoints, netip.AddrPortFrom(m.registration.PublicGateway, m.registration.GatewayPort).String())
	}
	for _, endpoint := range endpoints {
		for {
			conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", endpoint)
			if err == nil {
				conn.Close()
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("exit listener %s not ready: %w", endpoint, ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	conn, err := (&tls.Dialer{Config: &tls.Config{ServerName: m.registration.ExitHost, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp", m.entry.TLSAddress())
	if err != nil {
		return fmt.Errorf("public exit TLS is not ready: %w", err)
	}
	conn.Close()
	return nil
}

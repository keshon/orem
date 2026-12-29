package exitnode

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/certificates"
	"github.com/keshon/orem/apps/internal/exitnode/hysteria"
	"github.com/keshon/orem/apps/internal/exitnode/naive"
	"github.com/keshon/orem/apps/internal/gateway"
	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
	"github.com/keshon/orem/apps/internal/telemetry"
)

// Managed owns the local exit processes for the lifetime of a node agent.
type Managed struct {
	registration registration.Config
	assets       string
	cancel       context.CancelFunc
	done         sync.WaitGroup
	started      bool
	entry        ingress.Config
	hysteria     hysteria.Routes
	traffic      *telemetry.Ledger
	certificate  *certificates.Source
}

func NewManaged(registration registration.Config, assets string) *Managed {
	return &Managed{registration: registration, assets: assets}
}

func (m *Managed) Close() error {
	if m.cancel != nil {
		m.cancel()
		m.done.Wait()
		m.cancel = nil
	}
	m.started = false
	m.traffic = nil
	m.hysteria.Close()
	return nil
}

func (m *Managed) prepare(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	if err := m.start(ctx, address); err != nil {
		return err
	}
	if len(policy.Engines) > 0 {
		if err := m.certificate.Refresh(); err != nil {
			return err
		}
	}
	if m.hysteria.Config.State == "" {
		m.hysteria.Config = hysteria.Config{
			Assets:      m.assets,
			State:       m.registration.StateDir,
			Certificate: m.certificate.Path(),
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
	return m.hysteria.Prepare(ctx, address, policy)
}

func (m *Managed) Reconcile(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	err := m.prepare(ctx, address, policy)
	if m.hysteria.Config.State == "" {
		return err
	}
	return errors.Join(err, m.hysteria.Reconcile(ctx, address, policy))
}

func (m *Managed) Commit(policy nodepolicy.Snapshot) {
	m.hysteria.Commit(policy)
}

func (m *Managed) start(ctx context.Context, address netip.Addr) error {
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
	if err := r.CheckIdentity(); err != nil {
		return err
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
	err = naive.WriteConfigs(dir, m.assets, m.registration, m.entry)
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
	gateway := net.JoinHostPort("0.0.0.0", strconv.Itoa(int(r.GatewayPort)))
	env := append(os.Environ(), "XDG_DATA_HOME="+filepath.Join(dir, "data"), "XDG_CONFIG_HOME="+filepath.Join(dir, "config"))
	policyArgs := []string{"-exit-policy-state", r.StateDir, "-exit-policy-node", r.ID, "-exit-policy-key", r.PublicKey, "-exit-policy-unified"}
	ctx, m.cancel = context.WithCancel(ctx)
	start := func(name, binary string, args []string) {
		m.done.Add(1)
		go m.supervise(ctx, name, binary, args, env, dir)
	}
	naive.Start(m.assets, dir, r.StateDir, peers, policyArgs, start)
	start("issuer", executable, append([]string{"-mode", "issuer", "-listen", "127.0.0.1:8082", "-state", peers, "-cert", signer, "-key", signer, "-active-signer", active, "-rotation-state", rotation}, policyArgs...))
	start("gateway", executable, append([]string{"-mode", "gateway", "-listen", gateway, "-target", "127.0.0.1:9444", "-state", peers, "-cert", cert, "-key", key, "-ca", filepath.Join(pki, "ca.pem"), "-relay-observations", observations}, policyArgs...))
	start("certificate renewal", executable, []string{"-mode", "gateway-renewal", "-server-name", gatewayName, "-cert", cert, "-key", key, "-signer-cert", signer, "-signer-key", signer, "-active-signer", active, "-state", peers, "-relay-observations", observations, "-rotation-state", rotation})
	m.started = true
	m.done.Add(1)
	go m.refreshCertificates(ctx)
	m.startTraffic(ctx)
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

func (m *Managed) ready(ctx context.Context, address netip.Addr) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoints := []string{"127.0.0.1:8081", "127.0.0.1:8082", "127.0.0.1:1080", m.entry.TLSAddress(), "127.0.0.1:9444", "127.0.0.1:9446", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(m.registration.GatewayPort)))}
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

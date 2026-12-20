package engines

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

// Config locates the exit's existing certificate and upstream binaries.
type Config struct {
	Assets, State, Host, TLSDir, Fallback string
}

type Routes struct {
	Config Config
	active map[string]*routeEngine
}

type routeEngine struct {
	plan             nodepolicy.Engine
	address          netip.Addr
	reality, trojan  Xray
	hysteria         *Hysteria
	processes        []*engineProcess
	auth             *http.Server
	lastRegistry     string
	xrayCounters     counters
	hysteriaCounters counters
}

type engineProcess struct {
	command *exec.Cmd
	done    chan struct{}
}

func startProcess(ctx context.Context, binary string, args ...string) (*engineProcess, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &engineProcess{command: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}

func (p *engineProcess) alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *engineProcess) close() {
	_ = p.command.Process.Kill()
	<-p.done
}

func (r *Routes) Close() {
	for id, engine := range r.active {
		engine.close()
		delete(r.active, id)
	}
}

func (r *Routes) Apply(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	if r.active == nil {
		r.active = make(map[string]*routeEngine)
	}
	seen := make(map[string]bool, len(policy.Engines))
	for _, plan := range policy.Engines {
		if (plan.Route != "direct" && !enrollment.ValidRoute(plan.Route)) || seen[plan.Route] || plan.RealityPort < 1024 || plan.TrojanPort < 1024 || plan.HysteriaPort < 1024 || plan.RealityPort == plan.TrojanPort {
			return errors.New("invalid route engine plan")
		}
		seen[plan.Route] = true
		bind := address
		if plan.Bind.IsValid() {
			if !plan.Bind.Is4() || plan.Bind.IsUnspecified() {
				return errors.New("invalid public engine bind")
			}
			bind = plan.Bind
		}
		engine := r.active[plan.Route]
		if engine != nil && (engine.plan != plan || engine.address != bind) {
			return fmt.Errorf("retire the previous engine for route %s first", plan.Route)
		}
		if engine != nil && !engine.alive() {
			engine.close()
			delete(r.active, plan.Route)
			engine = nil
		}
		if engine == nil {
			var err error
			engine, err = r.start(ctx, bind, plan)
			if err != nil {
				return fmt.Errorf("route %s: %w", plan.Route, err)
			}
			r.active[plan.Route] = engine
		}
		if err := engine.apply(ctx, policy.Registry); err != nil {
			return fmt.Errorf("route %s: %w", plan.Route, err)
		}
	}
	for id, engine := range r.active {
		if !seen[id] {
			engine.close()
			delete(r.active, id)
		}
	}
	return nil
}

func (r *routeEngine) alive() bool {
	for _, p := range r.processes {
		if !p.alive() {
			return false
		}
	}
	return true
}

func (r *routeEngine) close() {
	for _, p := range r.processes {
		p.close()
	}
	if r.auth != nil {
		_ = r.auth.Close()
	}
}

func (r *routeEngine) apply(ctx context.Context, registry string) error {
	if r.lastRegistry == registry && registry != "" {
		return nil
	}
	allowed := map[stackstate.Protocol]map[string]string{stackstate.VLESS: {}, stackstate.Trojan: {}, stackstate.Hysteria2: {}}
	for row := range strings.SplitSeq(registry, "\n") {
		a := stackstate.ParseAccount(row)
		if a.FieldCount < 3 || !a.Enabled() || !a.AllowsGrant(r.plan.Route, false) {
			continue
		}
		route := stackstate.Route{ID: r.plan.Route}
		if r.plan.CredentialRoute != "" {
			route.ID = r.plan.CredentialRoute
			a.Routes = route.ID
		}
		for protocol, users := range allowed {
			credential, err := a.CredentialFor(route, protocol)
			if err != nil {
				return err
			}
			users[credential.Login] = credential.Secret
		}
	}
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.reality.Apply(timeout, allowed[stackstate.VLESS]); err != nil {
		return err
	}
	if err := r.trojan.Apply(timeout, allowed[stackstate.Trojan]); err != nil {
		return err
	}
	if err := r.hysteria.Apply(timeout, allowed[stackstate.Hysteria2]); err != nil {
		return err
	}
	r.lastRegistry = registry
	return nil
}

func (r *Routes) start(ctx context.Context, address netip.Addr, plan nodepolicy.Engine) (*routeEngine, error) {
	cert, key, err := r.Config.certificate()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(r.Config.State, "engines", plan.Route)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	engine := &routeEngine{plan: plan, address: address, xrayCounters: newCounters(), hysteriaCounters: newCounters()}
	success := false
	defer func() {
		if !success {
			engine.close()
		}
	}()
	api, err := freeAddress()
	if err != nil {
		return nil, err
	}
	stats, err := freeAddress()
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	var secret [32]byte
	if _, err = rand.Read(secret[:]); err != nil {
		listener.Close()
		return nil, err
	}
	engine.hysteria = &Hysteria{ControlURL: "http://" + stats, Secret: hex.EncodeToString(secret[:])}
	engine.auth = &http.Server{Handler: engine.hysteria, ReadHeaderTimeout: 5 * time.Second}
	go engine.auth.Serve(listener)
	binary := filepath.Join(r.Config.Assets, "orem-xray")
	engine.reality = Xray{Binary: binary, Address: api, Tag: "reality", Protocol: "vless"}
	engine.trojan = Xray{Binary: binary, Address: api, Tag: "trojan", Protocol: "trojan"}
	xray := xrayConfig(address, plan, api, r.Config.Host, r.Config.Fallback, cert, key)
	xp := filepath.Join(dir, "xray.json")
	if err = writeConfig(xp, xray); err != nil {
		return nil, err
	}
	process, err := startProcess(ctx, binary, "run", "-config", xp)
	if err != nil {
		return nil, err
	}
	engine.processes = append(engine.processes, process)
	hy := hysteriaConfig(address, plan.HysteriaPort, cert, key, "http://"+listener.Addr().String()+"/auth", stats, engine.hysteria.Secret)
	hp := filepath.Join(dir, "hysteria.json")
	if err = writeConfig(hp, hy); err != nil {
		return nil, err
	}
	process, err = startProcess(ctx, filepath.Join(r.Config.Assets, "orem-hysteria"), "server", "-c", hp)
	if err != nil {
		return nil, err
	}
	engine.processes = append(engine.processes, process)
	wait, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for _, endpoint := range []string{api, stats, netip.AddrPortFrom(address, plan.RealityPort).String(), netip.AddrPortFrom(address, plan.TrojanPort).String()} {
		for {
			conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(wait, "tcp", endpoint)
			if err == nil {
				conn.Close()
				break
			}
			if !engine.alive() {
				return nil, errors.New("protocol engine exited during startup")
			}
			select {
			case <-wait.Done():
				return nil, fmt.Errorf("protocol listener %s not ready", endpoint)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	success = true
	return engine, nil
}

func freeAddress() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer listener.Close()
	return listener.Addr().String(), nil
}

func writeConfig(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(path, raw)
}

func (c Config) certificate() (string, string, error) {
	var certs []string
	if c.TLSDir != "" {
		certs = []string{filepath.Join(c.TLSDir, "cert.pem")}
	} else {
		certs, _ = filepath.Glob(filepath.Join(c.State, "exit", "data", "caddy", "certificates", "*", c.Host, c.Host+".crt"))
	}
	for _, cert := range certs {
		key := strings.TrimSuffix(cert, ".crt") + ".key"
		if c.TLSDir != "" {
			key = filepath.Join(c.TLSDir, "key.pem")
		}
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err == nil && pair.Leaf.VerifyHostname(c.Host) == nil && time.Now().Before(pair.Leaf.NotAfter) {
			return cert, key, nil
		}
	}
	return "", "", errors.New("exit TLS certificate unavailable")
}

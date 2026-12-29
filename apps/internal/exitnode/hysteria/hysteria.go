// Package hysteria runs an authenticated Hysteria server per route.
package hysteria

import (
	"context"
	"crypto/rand"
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
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

// Config locates the exit's existing certificate and upstream binaries.
type Config struct {
	Assets, State, Certificate, WebFallback string
}

type Routes struct {
	Config Config
	mu     sync.Mutex // guards engines and their counters during sampling and reconciliation
	active map[string]*routeEngine
}

type routeEngine struct {
	config           Config
	dir              string
	plan             nodepolicy.Engine
	address          netip.Addr
	hysteria         *authenticator
	hysteriaProcess  *engineProcess
	auth             *http.Server
	authAddress      string
	authDone         chan struct{}
	lastRegistry     string
	needsApply       bool
	dirty            bool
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
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *engineProcess) close() {
	if p == nil {
		return
	}
	_ = p.command.Process.Kill()
	<-p.done
}

func (r *Routes) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, engine := range r.active {
		engine.close()
		delete(r.active, id)
	}
}

func (r *Routes) Prepare(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.apply(ctx, address, policy)
	return err
}

func (r *Routes) Reconcile(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	failed, err := r.apply(ctx, address, policy)
	for _, id := range failed {
		engine := r.active[id]
		if engine != nil && (engine.dirty || engine.lastRegistry != "" && engine.lastRegistry != policy.Registry) {
			// If the old grants cannot be confirmed after a partially applied
			// candidate, fail closed for that route and recreate it on retry.
			engine.close()
			delete(r.active, id)
		}
	}
	r.retire(policy)
	return err
}

func (r *Routes) apply(ctx context.Context, address netip.Addr, policy nodepolicy.Snapshot) ([]string, error) {
	if r.active == nil {
		r.active = make(map[string]*routeEngine)
	}
	binds := make(map[string]netip.Addr, len(policy.Engines))
	for _, plan := range policy.Engines {
		if (plan.Route != "direct" && !enrollment.ValidRoute(plan.Route)) || binds[plan.Route].IsValid() || !plan.Enabled() ||
			plan.HysteriaPort < 1024 || plan.RealityPort != 0 || plan.TrojanPort != 0 {
			return nil, errors.New("invalid route engine plan")
		}
		bind := address
		if plan.Bind.IsValid() {
			if !plan.Bind.Is4() || plan.Bind.IsUnspecified() {
				return nil, errors.New("invalid public engine bind")
			}
			bind = plan.Bind
		}
		engine := r.active[plan.Route]
		if engine != nil && (engine.plan.Route != plan.Route || engine.plan.CredentialRoute != plan.CredentialRoute || engine.plan.HysteriaPort != plan.HysteriaPort || engine.address != bind) {
			return nil, fmt.Errorf("retire the previous engine for route %s first", plan.Route)
		}
		binds[plan.Route] = bind
	}
	var failures error
	var failed []string
	for _, plan := range policy.Engines {
		engine := r.active[plan.Route]
		if engine == nil {
			var err error
			engine, err = r.start(ctx, binds[plan.Route], plan)
			if err != nil {
				failed = append(failed, plan.Route)
				failures = errors.Join(failures, fmt.Errorf("route %s: %w", plan.Route, err))
				continue
			}
			r.active[plan.Route] = engine
		} else if err := engine.recover(ctx); err != nil {
			failed = append(failed, plan.Route)
			failures = errors.Join(failures, fmt.Errorf("route %s: %w", plan.Route, err))
			continue
		}
		if err := engine.apply(ctx, policy.Registry); err != nil {
			failed = append(failed, plan.Route)
			failures = errors.Join(failures, fmt.Errorf("route %s: %w", plan.Route, err))
		}
	}
	return failed, failures
}

// Commit retires engines only after the durable policy has been published.
func (r *Routes) Commit(policy nodepolicy.Snapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retire(policy)
}

func (r *Routes) retire(policy nodepolicy.Snapshot) {
	seen := make(map[string]bool, len(policy.Engines))
	for _, plan := range policy.Engines {
		seen[plan.Route] = true
	}
	for id, engine := range r.active {
		if !seen[id] {
			engine.close()
			delete(r.active, id)
		}
	}
}

func (r *routeEngine) close() {
	r.hysteriaProcess.close()
	r.hysteriaProcess = nil
	if r.auth != nil {
		_ = r.auth.Close()
		<-r.authDone
		r.auth, r.authDone = nil, nil
	}
	r.authAddress = ""
	r.hysteria = nil
}

func (r *routeEngine) apply(ctx context.Context, registry string) error {
	if r.lastRegistry == registry && registry != "" && !r.needsApply && !r.dirty {
		return nil
	}
	// An interrupted update may have changed credentials. Force the next
	// reconciliation to restore all credentials even if the old registry returns.
	r.dirty = true
	allowed := make(map[string]string)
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
		credential, err := a.CredentialFor(route, stackstate.Hysteria2)
		if err != nil {
			return err
		}
		allowed[credential.Login] = credential.Secret
	}
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if r.plan.HysteriaPort != 0 {
		if err := r.hysteria.Apply(timeout, allowed); err != nil {
			return err
		}
	}
	r.lastRegistry = registry
	r.dirty, r.needsApply = false, false
	return nil
}

func (r *Routes) start(ctx context.Context, address netip.Addr, plan nodepolicy.Engine) (*routeEngine, error) {
	dir := filepath.Join(r.Config.State, "engines", plan.Route)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	engine := &routeEngine{config: r.Config, dir: dir, plan: plan, address: address}
	success := false
	defer func() {
		if !success {
			engine.close()
		}
	}()
	err := engine.recover(ctx)
	if err != nil {
		return nil, err
	}
	success = true
	return engine, nil
}

func (r *routeEngine) recover(ctx context.Context) error {
	var failures error
	if r.plan.HysteriaPort != 0 {
		if r.hysteria == nil {
			var secret [32]byte
			_, err := rand.Read(secret[:])
			if err != nil {
				return errors.Join(failures, err)
			}
			r.hysteria = &authenticator{Secret: hex.EncodeToString(secret[:])}
		}
		authErr := r.recoverAuth()
		failures = errors.Join(failures, authErr)
		if authErr == nil && !r.hysteriaProcess.alive() {
			r.needsApply = true
			failures = errors.Join(failures, r.startHysteria(ctx))
		}
	}
	return failures
}

func (r *routeEngine) recoverAuth() error {
	if r.auth != nil {
		select {
		case <-r.authDone:
		default:
			return nil
		}
	}
	address := r.authAddress
	if address == "" {
		address = "127.0.0.1:0"
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	r.authAddress = listener.Addr().String()
	server := &http.Server{Handler: r.hysteria, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	r.auth, r.authDone = server, done
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	return nil
}

func (r *routeEngine) startHysteria(ctx context.Context) error {
	stats, err := freeAddress()
	if err != nil {
		return err
	}
	path := filepath.Join(r.dir, "hysteria.json")
	config := hysteriaConfig(r.address, r.plan.HysteriaPort, r.config.Certificate, r.config.Certificate, "http://"+r.authAddress+"/auth", stats, r.hysteria.Secret, r.config.WebFallback)
	if err = writeConfig(path, config); err != nil {
		return err
	}
	process, err := startProcess(ctx, filepath.Join(r.config.Assets, "orem-hysteria"), "server", "-c", path)
	if err != nil {
		return err
	}
	err = waitProcess(ctx, process, stats)
	if err != nil {
		process.close()
		return err
	}
	r.hysteriaProcess = process
	r.hysteria.ControlURL = "http://" + stats
	r.hysteriaCounters = newCounters()
	return nil
}

func waitProcess(ctx context.Context, process *engineProcess, endpoints ...string) error {
	wait, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for _, endpoint := range endpoints {
		for {
			conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(wait, "tcp", endpoint)
			if err == nil {
				conn.Close()
				break
			}
			if !process.alive() {
				return errors.New("protocol engine exited during startup")
			}
			select {
			case <-wait.Done():
				return fmt.Errorf("protocol listener %s not ready", endpoint)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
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

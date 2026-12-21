package panel

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/health"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type routeHealth struct {
	Status       string            `json:"status,omitempty"`
	Milliseconds int64             `json:"milliseconds,omitempty"`
	CheckedAt    time.Time         `json:"checkedAt"`
	Vantage      string            `json:"vantage"`
	Protocols    map[string]string `json:"protocols,omitempty"`
}

func (p *panel) routeLatency(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	id := r.PathValue("id")
	catalog, err := stackstate.ReadCatalog(p.root)
	if err != nil {
		http.Error(w, "Route catalog unavailable.", http.StatusServiceUnavailable)
		return
	}
	route, exists := catalog.Route(id)
	if !exists {
		http.Error(w, "Unknown route.", http.StatusNotFound)
		return
	}
	result := p.checkRoute(ctx, route, catalog.Disabled)
	p.rememberHealth(catalog, route.ID, result)
	writeJSON(w, http.StatusOK, result)
}

func (p *panel) checkRoute(ctx context.Context, route stackstate.Route, disabled stackstate.DisabledProtocols) routeHealth {
	result := routeHealth{CheckedAt: time.Now().UTC(), Vantage: "controller", Protocols: make(map[string]string)}
	probe, err := newRouteProbe(route.ID)
	if err != nil {
		result.Status = "Probe unavailable"
		return result
	}
	physical := route.ListenerID()
	if len(route.Hops) == 0 {
		physical = "direct"
	}
	if physical != route.ID {
		probe.registry = strings.TrimSuffix(probe.registry, "\n") + "," + physical + "\n"
	}
	var release func()
	if route.ExitID == "local" {
		release, err = p.stageLocalRouteProbe(physical, probe)
	} else if p.exits != nil && len(p.exits.probeKey) != 0 {
		probe = p.exits.healthProbe(route.ID, physical)
		err = p.exits.waitHealthProbe(ctx, route.ExitID, probe)
		release = func() {}
	} else if p.exits != nil {
		release, err = p.exits.stagePolicy(ctx, &stagedReconnect{exitID: route.ExitID, direct: true, probeRegistry: probe.registry})
	} else {
		result.Status = "Policy unavailable"
		return result
	}
	if err != nil {
		result.Status = "Probe policy unavailable"
		return result
	}
	defer release()

	var endpoint netip.AddrPort
	if len(route.Hops) > 0 {
		endpoint = route.Hops[0]
	} else {
		addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", route.Host)
		if err != nil || len(addresses) == 0 {
			result.Status = "DNS failed"
			return result
		}
		endpoint = netip.AddrPortFrom(addresses[0].Unmap(), 443)
	}
	elapsed, err := p.enrollment.measureRouteTraffic(ctx, route.Host, endpoint, probe)
	if elapsed > 0 {
		result.Milliseconds = max(1, elapsed.Milliseconds())
	}
	if err != nil {
		result.Status = "Traffic check failed"
		result.Protocols["naive"] = err.Error()
	} else {
		result.Protocols["naive"] = "HTTPS and UDP passed"
	}
	if route.Protocols == nil {
		return result
	}
	probeCA := ""
	if p.enrollment != nil {
		probeCA = p.enrollment.probeCA
	}
	account := stackstate.Account{Login: probe.login, Password: probe.password, Routes: route.ID, Status: "enabled"}
	for _, protocol := range []stackstate.Protocol{stackstate.VLESS, stackstate.Trojan, stackstate.Hysteria2} {
		if !disabled.Enabled(protocol) {
			continue
		}
		credential, err := account.CredentialFor(route, protocol)
		if err == nil {
			err = health.VerifyProtocol(ctx, probeCA, route.Host, endpoint.Addr(), *route.Protocols, protocol, credential.Secret)
		}
		if err != nil {
			result.Status = "Traffic check failed"
			result.Protocols[string(protocol)] = fmt.Sprintf("%s", err)
			continue
		}
		result.Protocols[string(protocol)] = "HTTPS and UDP passed"
	}
	return result
}

func loadProbeKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, "health.key")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		raw = make([]byte, 32)
		_, err = rand.Read(raw)
		if err == nil {
			err = nodepolicy.WritePrivate(path, raw)
		}
	}
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid health probe key")
	}
	return raw, nil
}

func (p *exitPolicies) healthProbe(id, physical string) routeProbe {
	mac := hmac.New(sha256.New, p.probeKey)
	fmt.Fprint(mac, "orem health login v1:", id)
	login := "u" + hex.EncodeToString(mac.Sum(nil)[:8])
	mac.Reset()
	fmt.Fprint(mac, "orem health password v1:", id)
	password := hex.EncodeToString(mac.Sum(nil))
	grants := id
	if physical != id {
		grants += "," + physical
	}
	return routeProbe{login: login, password: password, registry: "probe-" + login + ":" + login + ":" + password + ":enabled:::" + grants + "\n"}
}

func (p *exitPolicies) healthProbeRows(route controller.ExitRoute) string {
	if len(p.probeKey) == 0 || route.ID == "" {
		return ""
	}
	var rows strings.Builder
	rows.WriteString(p.healthProbe(route.ID, "direct").registry)
	for _, physical := range route.Relays {
		logical := route.LogicalIDs[physical]
		if logical == "" {
			logical = physical
		}
		rows.WriteString(p.healthProbe(logical, physical).registry)
	}
	return rows.String()
}

func (p *exitPolicies) waitHealthProbe(ctx context.Context, id string, probe routeProbe) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		p.mu.Lock()
		r, err := p.load(id)
		snapshot, readErr := nodepolicy.ReadVerified(filepath.Join(p.dir, id+".policy"), id, p.key.Public().(ed25519.PublicKey))
		ready := err == nil && readErr == nil && p.online(id) && r.Applied == snapshot.Version && strings.Contains(snapshot.Registry, probe.registry)
		p.mu.Unlock()
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (p *panel) rememberHealth(catalog stackstate.Catalog, id string, result routeHealth) {
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(catalog.Topology())))
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if p.healthRevision != revision {
		p.healthRevision = revision
		p.health = make(map[string]routeHealth)
	}
	p.health[id] = result
}

func (p *panel) healthStatus(w http.ResponseWriter, r *http.Request) {
	topology, err := p.readTopology(r.Context())
	if err != nil {
		http.Error(w, "Route catalog unavailable.", http.StatusServiceUnavailable)
		return
	}
	p.healthMu.Lock()
	defer p.healthMu.Unlock()
	if topology.Revision != p.healthRevision {
		writeJSON(w, http.StatusOK, map[string]routeHealth{})
		return
	}
	writeJSON(w, http.StatusOK, p.health)
}

func (p *panel) runHealth(ctx context.Context) {
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		catalog, err := stackstate.ReadCatalog(p.root)
		if err == nil {
			for _, route := range catalog.Routes() {
				if ctx.Err() != nil {
					return
				}
				probeCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				result := p.checkRoute(probeCtx, route, catalog.Disabled)
				cancel()
				p.rememberHealth(catalog, route.ID, result)
			}
		}
		timer.Reset(5 * time.Minute)
	}
}

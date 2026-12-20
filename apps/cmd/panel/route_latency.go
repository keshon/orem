package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func (p *panel) routeLatency(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !username.MatchString(id) || id == "routes" {
		http.Error(w, "Invalid route ID.", http.StatusBadRequest)
		return
	}
	link, err := p.probeProfile(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "No eligible account"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	elapsed, err := p.measureRoute(ctx, link)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"status": "HTTPS failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"milliseconds": max(1, elapsed.Milliseconds())})
}

func (p *panel) probeProfile(ctx context.Context, route string) (string, error) {
	stack, err := stackstate.Read(p.root)
	if err != nil {
		return "", err
	}
	for _, account := range stack.Accounts {
		err = ctx.Err()
		if err != nil {
			return "", err
		}
		links, err := profiles.ForAccount(stack.Catalog, account, route)
		if err == nil && len(links) > 0 {
			return links[0].Link, nil
		}
	}
	return "", errors.New("no enabled account has the route")
}

func (p *panel) measureRoute(ctx context.Context, profile string) (time.Duration, error) {
	link, err := url.Parse(profile)
	if err != nil || link.Scheme != "naive+https" || link.Hostname() == "" || link.User == nil {
		return 0, errors.New("invalid NaiveProxy profile")
	}
	host := link.Query().Get("sni")
	if host == "" {
		host = link.Hostname()
	}
	port := link.Port()
	if port == "" {
		port = "443"
	}
	password, _ := link.User.Password()
	probe := routeProbe{login: link.User.Username(), password: password}
	transport, err := p.enrollment.routeProbeTransport(net.JoinHostPort(link.Hostname(), port))
	if err != nil {
		return 0, err
	}
	defer transport.CloseIdleConnections()

	start := time.Now()
	tunnel, err := openProbeTunnel(ctx, transport, host, "example.com:443", probe)
	if err != nil {
		return 0, err
	}
	defer tunnel.Close()
	if err := probeHTTPS(ctx, tunnel); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

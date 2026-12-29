package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/transport"
	"github.com/keshon/orem/apps/internal/wireguard"
)

// relayListeners is owned by the policy loop. Accepted connections own
// their relay path and can finish after the listener stops accepting.
type relayListeners struct {
	ports   map[uint16]bool
	slots   chan struct{}
	current map[uint16]*managedEntry
}

type managedEntry struct {
	plan   nodepolicy.RelayListenerPlan
	socket net.Listener
	path   *relayPath
	done   chan struct{}
}

func managedListeners(allowed string, slots chan struct{}) (*relayListeners, error) {
	entries := &relayListeners{ports: make(map[uint16]bool), slots: slots, current: make(map[uint16]*managedEntry)}
	if allowed == "" {
		return entries, nil
	}
	for item := range strings.SplitSeq(allowed, ",") {
		port, err := strconv.ParseUint(strings.TrimSpace(item), 10, 16)
		if err != nil || port < 1024 {
			return nil, errors.New("NODE_POLICY_LISTEN_PORTS must list TCP ports from 1024 to 65535")
		}
		entries.ports[uint16(port)] = true
	}
	return entries, nil
}

func (l *relayListeners) advertisedPorts() string {
	ports := make([]string, 0, len(l.ports))
	for _, port := range slices.Sorted(maps.Keys(l.ports)) {
		ports = append(ports, strconv.Itoa(int(port)))
	}
	return strings.Join(ports, ",")
}

func (l *relayListeners) matches(plans []nodepolicy.RelayListenerPlan) bool {
	if len(l.current) != len(plans) {
		return false
	}
	seen := make(map[uint16]bool, len(plans))
	for _, plan := range plans {
		current := l.current[plan.Port]
		if seen[plan.Port] || current == nil || current.plan != plan {
			return false
		}
		seen[plan.Port] = true
	}
	return true
}

func (l *relayListeners) apply(ctx context.Context, config *nodepolicy.RelayConfig, upstream, candidate, current, httpsCA string) error {
	if config.Prepare != nil || config.Upstream != upstream {
		return errors.New("managed listener cannot change the primary relay upstream or prepare its identity")
	}
	entries, err := l.stage(ctx, config, filepath.Dir(current), httpsCA, true)
	if err != nil {
		return err
	}
	if err = saveAppliedRelayPolicy(candidate, current); err != nil {
		l.closeStaged(entries)
		return err
	}
	l.activate(entries)
	return nil
}

func (l *relayListeners) restore(ctx context.Context, config *nodepolicy.RelayConfig, dir, httpsCA string) error {
	l.removeStopped()
	entries := make(map[uint16]*managedEntry)
	var failures error
	for _, plan := range config.ListenerPlans() {
		if entries[plan.Port] != nil {
			failures = errors.Join(failures, fmt.Errorf("duplicate listener port %d", plan.Port))
			continue
		}
		if current := l.current[plan.Port]; current != nil && current.plan == plan {
			entries[plan.Port] = current
			continue
		}
		if current := l.current[plan.Port]; current != nil {
			current.close()
			delete(l.current, plan.Port)
		}
		entry, err := l.open(ctx, config, plan, dir, httpsCA, false)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("restore port %d: %w", plan.Port, err))
			continue
		}
		entries[plan.Port] = entry
	}
	l.activate(entries)
	return failures
}

func (l *relayListeners) stage(ctx context.Context, config *nodepolicy.RelayConfig, dir, httpsCA string, enrollIdentity bool) (map[uint16]*managedEntry, error) {
	l.removeStopped()
	plans := config.ListenerPlans()
	ports := make(map[uint16]bool, len(plans))
	routes := make(map[string]bool, len(plans))
	for _, plan := range plans {
		if ports[plan.Port] || routes[plan.Route] {
			return nil, errors.New("managed listeners must have distinct ports and routes")
		}
		ports[plan.Port], routes[plan.Route] = true, true
		if current := l.current[plan.Port]; current != nil && current.plan != plan {
			if !plan.MTLS || current.plan.Route != plan.Route || current.plan.Identity.ID != plan.Identity.ID {
				return nil, fmt.Errorf("remove the old listener on port %d before reusing it", plan.Port)
			}
		}
	}

	// Verify public downstream reachability before replacing any active listener.
	for _, plan := range plans {
		if !plan.MTLS {
			continue
		}
		if current := l.current[plan.Port]; current != nil && current.plan == plan {
			continue
		}
		target := plan.Identity.Gateway
		if plan.ForwardTo != "" {
			target = plan.ForwardTo
		}
		var conn net.Conn
		var err error
		if plan.ForwardTo == "" {
			if enrollIdentity {
				err = prepareRelayIdentity(ctx, plan.Route, plan.Identity, dir, httpsCA)
			}
			if err != nil {
				return nil, err
			}
			config, pathErr := preparedProbeTLS(plan.Route, plan.Identity, dir, httpsCA)
			if pathErr != nil {
				return nil, pathErr
			}
			conn, err = dialStream(ctx, target, config, plan.Route, nodepolicy.StreamNaive)
		} else {
			dialer := net.Dialer{Timeout: connectTimeout}
			conn, err = dialer.DialContext(ctx, "tcp", target)
		}
		if err != nil {
			return nil, fmt.Errorf("stream downstream %s: %w", target, err)
		}
		conn.Close()
	}
	entries := make(map[uint16]*managedEntry, len(plans))
	for _, plan := range plans {
		if current := l.current[plan.Port]; current != nil {
			if current.plan == plan {
				entries[plan.Port] = current
				continue
			}
			current.close()
			delete(l.current, plan.Port)
		}
		entry, err := l.open(ctx, config, plan, dir, httpsCA, enrollIdentity)
		if err != nil {
			l.closeStaged(entries)
			return nil, err
		}
		entries[plan.Port] = entry
	}
	return entries, nil
}

func (l *relayListeners) closeStaged(entries map[uint16]*managedEntry) {
	for port, entry := range entries {
		if l.current[port] == nil {
			entry.close()
		}
	}
}

func (l *relayListeners) open(ctx context.Context, config *nodepolicy.RelayConfig, plan nodepolicy.RelayListenerPlan, dir, httpsCA string, enrollIdentity bool) (*managedEntry, error) {
	if plan.LegacyForwardTo != "" && (!plan.MTLS || plan.ForwardTo == "" || !validPolicyUpstream(plan.LegacyForwardTo)) {
		return nil, errors.New("invalid legacy transit target")
	}
	if !l.ports[plan.Port] {
		return nil, errors.New("managed listener port is not allowed on this relay")
	}
	if !enrollment.ValidRoute(plan.Route) || plan.Route == config.Route {
		return nil, errors.New("managed listener requires a different route ID")
	}
	if plan.ForwardTo != "" {
		if plan.MTLS && (!plan.Peer.Is4() || plan.Peer.IsUnspecified() || wireguard.Pool.Contains(plan.Peer)) {
			return nil, errors.New("stream transit requires its previous public peer")
		}
		if config.Address == "" || !validPolicyUpstream(plan.ForwardTo) || plan.Identity.ID == "" ||
			plan.Identity.URL != "" || plan.Identity.Token != "" || plan.Identity.Gateway != "" || plan.Identity.ServerName != "" {
			return nil, errors.New("invalid transit listener policy")
		}
		bind := plan.Bind
		if bind != "" {
			address, err := netip.ParseAddr(bind)
			if err != nil || !wireguard.Pool.Contains(address) {
				return nil, errors.New("transit bind is outside the private link pool")
			}
		}
		socket, err := net.Listen("tcp", net.JoinHostPort(bind, strconv.Itoa(int(plan.Port))))
		if err != nil {
			return nil, fmt.Errorf("open transit listener: %w", err)
		}
		return &managedEntry{plan: plan, socket: socket}, nil
	}
	_, err := relayEnrollmentEndpoint(plan.Identity.URL)
	if err != nil {
		return nil, errors.New("invalid listener enrollment endpoint")
	}
	address := ":" + strconv.Itoa(int(plan.Port))
	socket, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("open managed listener on %s: %w", address, err)
	}
	if enrollIdentity {
		err = prepareRelayIdentity(ctx, plan.Route, plan.Identity, dir, httpsCA)
		if err != nil {
			socket.Close()
			return nil, err
		}
	}
	path, err := preparedRelayPath(ctx, plan.Route, plan.Identity, dir, httpsCA)
	if err != nil {
		socket.Close()
		return nil, err
	}
	return &managedEntry{plan: plan, socket: socket, path: path}, nil
}

func (l *relayListeners) activate(entries map[uint16]*managedEntry) {
	for port, entry := range l.current {
		if entries[port] == nil {
			entry.close()
		}
	}
	for port, entry := range entries {
		if l.current[port] == nil {
			l.serve(entry)
		}
	}
	l.current = entries
}

func (l *relayListeners) serve(entry *managedEntry) {
	var forward func(net.Conn)
	if entry.plan.ForwardTo == "" {
		upstream := new(atomic.Pointer[string])
		upstream.Store(&entry.path.upstream)
		relay := tcpRelay{route: entry.plan.Route, upstream: upstream, tls: entry.path.tls}
		if entry.plan.MTLS {
			relay.service = nodepolicy.StreamNaive
		}
		forward = relay.forward
	} else {
		forward = func(front net.Conn) {
			if entry.plan.MTLS {
				remote, err := netip.ParseAddrPort(front.RemoteAddr().String())
				if err != nil || remote.Addr().Unmap() != entry.plan.Peer && remote.Addr().Unmap() != entry.plan.PrivatePeer {
					return
				}
			}
			target := entry.plan.ForwardTo
			if entry.plan.LegacyForwardTo != "" {
				ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
				replay, _, protocols := clientHello(ctx, front)
				cancel()
				front = replay
				if !slices.Contains(protocols, streamALPN) {
					target = entry.plan.LegacyForwardTo
				}
			}
			transport.ForwardTCP(front, target, connectTimeout)
		}
	}
	entry.done = make(chan struct{})
	go func() {
		defer close(entry.done)
		if err := transport.ServeTCP(entry.socket, l.slots, forward); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("managed relay listener on %d: %v", entry.plan.Port, err)
		}
	}()
}

func (l *relayListeners) removeStopped() {
	for port, entry := range l.current {
		select {
		case <-entry.done:
			entry.close()
			delete(l.current, port)
		default:
		}
	}
}

func (l *relayListeners) close() {
	for port, entry := range l.current {
		entry.close()
		delete(l.current, port)
	}
}

func (e *managedEntry) close() {
	e.socket.Close()
	if e.path != nil {
		e.path.cancel()
	}
}

func (l *relayListeners) currentRoute(route string) *managedEntry {
	for _, entry := range l.current {
		if entry.plan.Route == route {
			return entry
		}
	}
	return nil
}

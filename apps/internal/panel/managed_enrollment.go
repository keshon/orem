package panel

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/stackstate"
)

type relayExit struct {
	host         string
	serverName   string
	port         uint16
	controlToken string
	local        *relayEnrollment
}

func (p *panel) managedListenerExit(id string) (relayExit, error) {
	if id != "local" {
		return p.relayExit(id)
	}
	if p.enrollment == nil {
		return relayExit{}, errors.New("the stack exit has no relay gateway")
	}
	address, err := url.Parse(p.enrollment.URL)
	if err != nil || address.Hostname() == "" {
		return relayExit{}, errors.New("the stack exit has no enrollment hostname")
	}
	return relayExit{host: address.Hostname(), local: p.enrollment}, nil
}

func (x relayExit) gateway() string {
	if x.local != nil {
		return x.local.Gateway
	}
	return net.JoinHostPort(x.host, strconv.Itoa(int(x.port)))
}

func (x relayExit) gatewayName() string {
	if x.local != nil {
		return x.local.GatewayName
	}
	if x.serverName != "" {
		return x.serverName
	}
	return x.host
}

func (x relayExit) enrollmentURL() string {
	if x.local != nil {
		return x.local.URL
	}
	return "https://" + x.host + "/relay-enroll"
}

func (x relayExit) invite(ctx context.Context, route string) (string, error) {
	if x.local != nil {
		return x.local.store.Invite(route, time.Now())
	}
	var response struct{ Token string }
	err := x.control(ctx, http.MethodPost, "invite", route, &response)
	return response.Token, err
}

func (x relayExit) hasPeer(ctx context.Context, route string) (bool, error) {
	var peer enrollment.Peer
	var err error
	if x.local != nil {
		peer, err = x.local.store.Lookup(enrollment.Address(route))
	} else {
		err = x.control(ctx, http.MethodGet, "peer", route, &peer)
	}
	return err == nil && peer.Route == route, err
}

// Older controllers allowed IPv4 literals on existing exit routes.
// New registrations and route changes still require DNS names.
func storedExitHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	return stackstate.ValidExitHost(host) || err == nil && addr.Is4()
}

// retireListenerIdentity runs under the policy lock. A remote exit must
// have applied the route removal before its issuer will retire the key.
func (p *panel) retireListenerIdentity(ctx context.Context, id, route string) error {
	if id == "local" {
		if p.enrollment == nil {
			return errors.New("local relay enrollment is unavailable")
		}
		return p.enrollment.store.Retire(route)
	}
	routes, err := controller.ReadExitRoutes(p.policies.registry)
	if err != nil {
		return err
	}
	host := routes[id].Host
	record, err := fleet.Load(p.policies.dir, id)
	if err != nil || !storedExitHost(host) || record.RelayControl == "" {
		return errors.New("remote relay enrollment is unavailable")
	}
	target := relayExit{host: host, controlToken: record.RelayControl}
	return target.control(ctx, http.MethodPost, "retire", route, &struct{}{})
}

func (p *panel) relayExit(id string) (relayExit, error) {
	if p.policies == nil || !exitID.MatchString(id) || id == "local" {
		return relayExit{}, errors.New("choose a registered exit with an active relay gateway")
	}
	routes, err := controller.ReadExitRoutes(p.policies.registry)
	if err != nil {
		return relayExit{}, errors.New("could not read exit routes")
	}
	route := routes[id]
	if !storedExitHost(route.Host) {
		return relayExit{}, errors.New("attach a direct route to set the exit hostname first")
	}
	p.policies.mu.Lock()
	record, err := fleet.Load(p.policies.dir, id)
	online := p.policies.online(id)
	p.policies.mu.Unlock()
	if err != nil || !online {
		return relayExit{}, errors.New("the exit has not checked in recently")
	}
	if err != nil || record.RelayPort == 0 || record.RelayVersion == 0 ||
		record.Applied < record.RelayVersion || record.RelayControl == "" {
		return relayExit{}, errors.New("the exit has not acknowledged its relay gateway configuration")
	}
	target := relayExit{host: route.Host, port: record.RelayPort, controlToken: record.RelayControl}
	if record.Node != nil {
		target.serverName = record.Node.GatewayName
	}
	return target, nil
}

func (p *panel) verifyManagedEntry(ctx context.Context, target relayExit, route, hop string, policyRequired bool) error {
	var peer enrollment.Peer
	var err error
	if target.local != nil {
		peer, err = target.local.store.Lookup(enrollment.Address(route))
	} else {
		err = target.control(ctx, http.MethodGet, "peer", route, &peer)
	}
	if err != nil || peer.Route != route || !archiveDigest.MatchString(peer.Key) {
		return errors.New("enroll the entry on the selected exit first")
	}
	return p.enrollment.verifyEntry(ctx, "https://"+target.host, route, hop, peer.Key, policyRequired)
}

func (x relayExit) control(ctx context.Context, method, operation, route string, dst any) error {
	endpoint := "https://" + x.host + "/.well-known/naive-relay-control/" + operation + "/" + route
	request, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+x.controlToken)

	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("exit relay control request was rejected")
	}
	return json.NewDecoder(http.MaxBytesReader(nil, response.Body, 4096)).Decode(dst)
}

func (p *panel) verifyExitIngress(ctx context.Context, node *fleet.Node) error {
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", node.ExitHost)
	if err != nil || !slices.ContainsFunc(addresses, func(address netip.Addr) bool { return address.Unmap() == node.Address }) {
		return errors.New("the exit hostname does not resolve to the registered VPS")
	}
	endpoint := netip.AddrPortFrom(node.Address, 443)
	transport, err := p.enrollment.routeProbeTransport(endpoint.String())
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+node.ExitHost+"/", nil)
	if err != nil {
		return err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return errors.New("the exit public HTTPS listener is unavailable or has an invalid certificate")
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("the exit public HTTPS listener is not ready")
	}
	return nil
}

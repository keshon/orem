package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/agent"
	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func startRelayPolicy(mode, route, httpsCA string, active *atomic.Pointer[tls.Config], target *atomic.Pointer[string], prepared *atomic.Pointer[relayPaths], slots chan struct{}) (func(), error) {
	rawURL, id, keyPath := os.Getenv("NODE_POLICY_URL"), os.Getenv("NODE_POLICY_ID"), os.Getenv("NODE_POLICY_KEY")
	token, dir := os.Getenv("NODE_POLICY_TOKEN"), os.Getenv("NODE_POLICY_STATE")
	if rawURL == "" && id == "" && keyPath == "" && token == "" && dir == "" {
		return func() {}, nil
	}
	address, err := url.Parse(rawURL)
	if err != nil || mode != "entry" && mode != "managed" || !enrollment.ValidRoute(route) || id == "" || token == "" || dir == "" ||
		address.Scheme != "https" || address.Hostname() == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return nil, errors.New("relay policy requires an enrolled entry, HTTPS policy URL, node ID, token and private state directory")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid policy signing key")
	}
	err = os.MkdirAll(dir, 0700)
	if err != nil {
		return nil, err
	}
	entries, err := managedListeners(os.Getenv("NODE_POLICY_LISTEN_PORTS"), slots)
	if err != nil {
		return nil, err
	}
	source := nodepolicy.Source{
		URL: address, Token: token, Dir: dir, Node: id, Key: ed25519.PublicKey(key),
		RelayRoute: route, ListenerPorts: entries.advertisedPorts(), MultiListener: mode == "managed",
	}
	ctx, cancel := context.WithCancel(context.Background())
	if prepared != nil {
		restorePreparedRelay(ctx, source, prepared, httpsCA)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer entries.close()
		runtime := relayRuntime{source: source, active: active, target: target, prepared: prepared, entries: entries, httpsCA: httpsCA}
		agent.Run(ctx, source, runtime, 15*time.Second)
	}()
	return func() {
		cancel()
		<-done
	}, nil
}

type relayRuntime struct {
	source   nodepolicy.Source
	active   *atomic.Pointer[tls.Config]
	target   *atomic.Pointer[string]
	prepared *atomic.Pointer[relayPaths]
	entries  *relayListeners
	httpsCA  string
}

func (r relayRuntime) Restore(ctx context.Context) (uint64, error) {
	current := activePolicyPath(r.source)
	saved, err := nodepolicy.ReadVerified(current, r.source.Node, r.source.Key)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if saved.Relay == nil || saved.Relay.Route != r.source.RelayRoute || !relayPolicyMatchesMode(saved.Relay, r.active == nil) {
		return 0, errors.New("saved policy does not match the relay mode or route")
	}
	r.target.Store(&saved.Relay.Upstream)
	err = r.entries.restore(ctx, saved.Relay, r.source.Dir, r.httpsCA)
	if err != nil {
		return 0, err
	}
	return saved.Version, nil
}

func (r relayRuntime) Apply(ctx context.Context, policy nodepolicy.Candidate, applied uint64) error {
	next, err := r.source.Install(policy)
	if err != nil || next.Version <= applied {
		return err
	}
	return r.applySnapshot(ctx, next)
}

func activePolicyPath(source nodepolicy.Source) string {
	name := "relay-active.json"
	if source.Unified {
		name = "node-active.json"
	}
	return filepath.Join(source.Dir, name)
}

func (r relayRuntime) applySnapshot(ctx context.Context, next nodepolicy.Snapshot) error {
	if !relayPolicyMatchesMode(next.Relay, r.active == nil) {
		return errors.New("signed policy does not match the relay mode")
	}
	current := activePolicyPath(r.source)
	candidate := filepath.Join(r.source.Dir, "node-policy.json")
	plans := next.Relay.ListenerPlans()
	if r.active == nil && r.entries.matches(plans) {
		return saveAppliedRelayPolicy(candidate, current)
	}
	if r.active == nil || len(plans) > 0 && !r.entries.matches(plans) {
		return r.entries.apply(ctx, next.Relay, *r.target.Load(), candidate, current, r.httpsCA)
	}
	err := applyRelayPolicy(ctx, next, r.active, r.target, r.prepared, candidate, current, r.httpsCA)
	if err == nil && len(plans) == 0 {
		r.entries.close()
	}
	return err
}

func relayPolicyMatchesMode(config *nodepolicy.RelayConfig, standalone bool) bool {
	if standalone {
		ip := net.ParseIP(config.Address)
		return ip != nil && ip.To4() != nil && config.Upstream == "" && config.Prepare == nil
	}
	return config.Address == "" && validPolicyUpstream(config.Upstream)
}

func applyRelayPolicy(ctx context.Context, snapshot nodepolicy.Snapshot, active *atomic.Pointer[tls.Config], target *atomic.Pointer[string], prepared *atomic.Pointer[relayPaths], candidate, current, httpsCA string) error {
	if snapshot.Relay == nil || !validPolicyUpstream(snapshot.Relay.Upstream) {
		return errors.New("invalid signed relay upstream")
	}
	if snapshot.Relay.Prepare != nil {
		if snapshot.Relay.Upstream != *target.Load() {
			return errors.New("identity preparation cannot change the active upstream")
		}
		err := prepareRelayIdentity(ctx, snapshot.Relay.Route, *snapshot.Relay.Prepare, filepath.Dir(current), httpsCA)
		if err != nil {
			return err
		}
		path, err := preparedRelayPath(ctx, snapshot.Relay.Route, *snapshot.Relay.Prepare, filepath.Dir(current), httpsCA)
		if err != nil {
			return err
		}
		err = saveAppliedRelayPolicy(candidate, preparedPathFile(filepath.Dir(current), path.serverName))
		if err != nil {
			path.cancel()
			return err
		}
		publishPreparedPath(prepared, path)
		return saveAppliedRelayPolicy(candidate, current)
	}
	probe, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: active.Load()}
	conn, err := dialer.DialContext(probe, "tcp", snapshot.Relay.Upstream)
	if err != nil {
		return errors.New("candidate upstream did not accept the relay TLS identity")
	}
	defer conn.Close()
	if !prepareStream(conn, snapshot.Relay.Route, "") {
		return errors.New("candidate upstream did not accept the route preface")
	}
	err = saveAppliedRelayPolicy(candidate, current)
	if err != nil {
		return err
	}
	upstream := snapshot.Relay.Upstream
	target.Store(&upstream)
	return nil
}

func preparedPathFile(dir, name string) string {
	digest := sha256.Sum256([]byte(name))
	return filepath.Join(dir, "relay-prepared-"+hex.EncodeToString(digest[:])+".json")
}

func publishPreparedPath(prepared *atomic.Pointer[relayPaths], path *relayPath) {
	all := make(relayPaths)
	if previous := prepared.Load(); previous != nil {
		maps.Copy(all, *previous)
	}
	old := all[path.serverName]
	all[path.serverName] = path
	prepared.Store(&all)
	if old != nil && old.cancel != nil {
		old.cancel()
	}
}

func restorePreparedRelay(ctx context.Context, source nodepolicy.Source, prepared *atomic.Pointer[relayPaths], httpsCA string) {
	entries, err := os.ReadDir(source.Dir)
	if err != nil {
		log.Printf("read prepared relay paths for %s: %v", source.Node, err)
		return
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "relay-prepared-") || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		file := filepath.Join(source.Dir, entry.Name())
		snapshot, err := nodepolicy.ReadVerified(file, source.Node, source.Key)
		if err != nil || snapshot.Relay == nil || snapshot.Relay.Route != source.RelayRoute || snapshot.Relay.Prepare == nil {
			continue
		}
		plan := *snapshot.Relay.Prepare
		if preparedPathFile(source.Dir, strings.ToLower(plan.ServerName)) != file {
			continue
		}
		path, err := preparedRelayPath(ctx, source.RelayRoute, plan, source.Dir, httpsCA)
		if err != nil {
			continue
		}
		publishPreparedPath(prepared, path)
	}
}

func loadPreparedIdentity(route string, plan nodepolicy.RelayIdentityPlan, dir, httpsCA string) (*renewal, error) {
	id, err := hex.DecodeString(plan.ID)
	if err != nil || len(id) != 16 || !validPolicyUpstream(plan.Gateway) || plan.ServerName == "" {
		return nil, errors.New("invalid prepared relay path")
	}
	entry := filepath.Join(dir, "prepared-"+plan.ID, "entry")
	cert, key, ca := filepath.Join(entry, "entry.pem"), filepath.Join(entry, "entry.key"), filepath.Join(entry, "ca.pem")
	config, err := relayTLS("entry", cert, key, ca, plan.ServerName, "")
	if err != nil {
		return nil, err
	}
	endpoint, err := relayEnrollmentEndpoint(plan.URL)
	if err != nil {
		return nil, err
	}
	endpoint.Path, endpoint.RawPath, endpoint.RawQuery, endpoint.Fragment = "/relay-renew", "", "", ""
	active := new(atomic.Pointer[tls.Config])
	active.Store(config)
	target := new(atomic.Pointer[string])
	target.Store(&plan.Gateway)
	return newRenewal(config, active, route, target, cert, key, ca, endpoint.String(), httpsCA)
}

func preparedRelayPath(ctx context.Context, route string, plan nodepolicy.RelayIdentityPlan, dir, httpsCA string) (*relayPath, error) {
	identity, err := loadPreparedIdentity(route, plan, dir, httpsCA)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(ctx)
	go identity.run(lifetime, time.Hour)
	go reloadTLS(lifetime, identity.active, "entry", identity.certPath, "", identity.caPath, 15*time.Second)
	return &relayPath{serverName: strings.ToLower(plan.ServerName), upstream: plan.Gateway, tls: identity.active, cancel: cancel}, nil
}

// Probe preparation owns no background tasks. Renew a due or expired identity
// synchronously before testing the candidate route.
func preparedProbeTLS(route string, plan nodepolicy.RelayIdentityPlan, dir, httpsCA string) (*tls.Config, error) {
	identity, err := loadPreparedIdentity(route, plan, dir, httpsCA)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if identity.current.Load().Leaf.NotAfter.Sub(now) <= 30*24*time.Hour {
		err = identity.check(now)
		if err != nil {
			return nil, err
		}
		err = refreshTLS(identity.active, "entry", "", "", identity.caPath)
		if err != nil {
			return nil, err
		}
	}
	return identity.active.Load(), nil
}

// The public issuer and the private mTLS gateway use independent TLS identities.
func relayEnrollmentEndpoint(address string) (*url.URL, error) {
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("invalid relay enrollment endpoint")
	}
	return endpoint, nil
}

func saveAppliedRelayPolicy(candidate, current string) error {
	signed, err := os.ReadFile(candidate)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(current, signed)
}

func prepareRelayIdentity(ctx context.Context, route string, plan nodepolicy.RelayIdentityPlan, dir, httpsCA string) error {
	generation, err := hex.DecodeString(plan.ID)
	if err != nil || len(generation) != 16 || len(plan.Token) != 64 || !validPolicyUpstream(plan.Gateway) || plan.ServerName == "" {
		return errors.New("invalid signed relay identity plan")
	}
	prepared := filepath.Join(dir, "prepared-"+plan.ID)
	err = enroll(plan.URL, httpsCA, route, prepared, strings.NewReader(plan.Token))
	if err != nil {
		return errors.New("the target exit did not issue the staged relay identity")
	}
	entry := filepath.Join(prepared, "entry")
	config, err := relayTLS("entry", filepath.Join(entry, "entry.pem"), filepath.Join(entry, "entry.key"),
		filepath.Join(entry, "ca.pem"), plan.ServerName, "")
	if err != nil {
		return errors.New("could not load the staged relay identity")
	}
	probe, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: config}
	conn, err := dialer.DialContext(probe, "tcp", plan.Gateway)
	if err != nil {
		return errors.New("target gateway did not accept the staged identity")
	}
	defer conn.Close()
	if !prepareStream(conn, route, "") {
		return errors.New("could not send the staged route preface")
	}
	return nil
}

func validPolicyUpstream(upstream string) bool {
	host, port, err := net.SplitHostPort(upstream)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

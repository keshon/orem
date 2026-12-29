package panel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestMTLSCapabilityLossDoesNotReplaceActivePolicy(t *testing.T) {
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &policyService{dir: dir, key: key, registry: filepath.Join(dir, "users")}
	const id = "exit-a"
	const linkKey = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	record := fleet.Record{TokenHash: hashExitToken("token"), SupportsMTLS: true, Published: 1, Node: &fleet.Node{Address: netip.MustParseAddr("192.0.2.1"), PublicKey: linkKey}}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(dir, id+".policy")
	if _, _, err := nodepolicy.UpdateSnapshot(policyFile, nodepolicy.Snapshot{Node: id, OptionalLinks: true}, key); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, streams := range []string{"", "1"} {
		r := httptest.NewRequest(http.MethodGet, "/exit-policy/"+id, nil)
		r.SetPathValue("id", id)
		r.Header.Set("Authorization", "Bearer token")
		r.Header.Set("X-OREM-Node", "1")
		r.Header.Set("X-OREM-Link-Key", linkKey)
		r.Header.Set("X-OREM-Streams", streams)
		w := httptest.NewRecorder()
		p.serve(w, r)
		if w.Code != http.StatusConflict {
			t.Fatalf("capability loss returned %d: %s", w.Code, w.Body)
		}
	}
	after, err := os.ReadFile(policyFile)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("capability loss replaced signed policy", err)
	}
	saved, err := os.ReadFile(fleet.RecordPath(p.dir, id))
	if err != nil || !bytes.Equal(raw, saved) {
		t.Fatal("capability loss modified registration", err)
	}
}

func TestRegisterNodeLinkPort(t *testing.T) {
	for _, port := range []int{0, 80, 442, 443, 444, 1023, 1024, 65535} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			exits := &policyService{dir: t.TempDir(), publicHost: "master.example.com", key: private}
			p := &panel{policies: exits, enrollment: &relayEnrollment{Image: "orem-test:local"}}
			body := fmt.Sprintf(`{"address":"192.0.2.10","linkPort":%d,"firstPort":29443,"lastPort":29450}`, port)
			r := httptest.NewRequest(http.MethodPost, "/setup/nodes/relay", strings.NewReader(body))
			r.SetPathValue("id", "relay")
			w := httptest.NewRecorder()
			p.registerNode(w, r)

			valid := port == 443 || port >= 1024
			if !valid {
				if w.Code != http.StatusBadRequest || w.Header().Get("X-OREM-Field") != "link-port" {
					t.Fatalf("invalid port: %d %s", w.Code, w.Body)
				}
				return
			}
			if w.Code != http.StatusCreated {
				t.Fatalf("registration: %d %s", w.Code, w.Body)
			}
			record, err := fleet.Load(exits.dir, "relay")
			if err != nil || record.Node.LinkPort != uint16(port) {
				t.Fatalf("saved port: %v", err)
			}
			config, err := exits.linksFor("relay", record)
			if err != nil || config.Port != uint16(port) {
				t.Fatalf("compiled link port: %v", err)
			}
		})
	}
}

func TestRegisterLegacyExitKeepsCatalogBinding(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, ".state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "key")
	if err = os.WriteFile(key, []byte(hex.EncodeToString(private)), 0600); err != nil {
		t.Fatal(err)
	}
	exits, err := configurePolicies(root, key, "master.example.com")
	if err != nil {
		t.Fatal(err)
	}
	const id = "archive"
	const login = "u1111111111111111"
	const catalog = "# exit-route archive archive archive.example.com " + login + "\n# relay-exit relay archive 192.0.2.10:443\n"
	if err = os.WriteFile(filepath.Join(state, "routes.conf"), []byte(catalog), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(exits.registry, []byte("allowed:"+login+":"+strings.Repeat("a", 64)+":enabled:2026-01-01:"+strings.Repeat("b", 64)+":archive,relay\n"), 0600); err != nil {
		t.Fatal(err)
	}
	logins := []string{login, "u2222222222222222"}
	if _, err = exits.newRegistration(id, fleet.Record{Logins: logins, RelayPort: 17442}); err != nil {
		t.Fatal(err)
	}
	p := &panel{policies: exits, enrollment: &relayEnrollment{Image: "orem-test:local", Gateway: "master.example.com:17442", GatewayName: "master.internal"}}
	register := func(port int, origin string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"address": "192.0.2.11", "linkPort": 29546, "gatewayPort": port, "exitHost": "archive.example.com", "gatewayName": "archive.example.com", "legacyRoot": "/opt/old", "tlsDir": "/etc/certs", "webUpstream": origin, "ingress": "traefik", "users": []string{"allowed"}})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/setup/nodes/"+id, bytes.NewReader(body))
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		p.registerNode(w, r)
		return w
	}
	if w := register(17443, "http://127.0.0.1:13000"); w.Code != http.StatusConflict {
		t.Fatalf("changed gateway port accepted: %d", w.Code)
	}
	if w := register(17442, "http://192.0.2.11:13000"); w.Code != http.StatusBadRequest || w.Header().Get("X-OREM-Field") != "web-upstream" {
		t.Fatalf("invalid origin did not report a website field error: %d %s", w.Code, w.Body)
	}
	if w := register(17442, "http://127.0.0.1:13000"); w.Code != http.StatusCreated {
		t.Fatalf("legacy migration failed: %d %s", w.Code, w.Body)
	}
	record, err := fleet.Load(exits.dir, id)
	if err != nil || record.Node == nil || record.Node.GatewayName != "archive.example.com" || record.Node.WebUpstream != "http://127.0.0.1:13000" || !slices.Equal(record.Logins, logins) {
		t.Fatal("legacy registration binding changed")
	}
	if w := register(17442, "http://127.0.0.1:13000"); w.Code != http.StatusCreated {
		t.Fatalf("legacy migration retry failed: %d %s", w.Code, w.Body)
	}
	actual, err := os.ReadFile(filepath.Join(state, "routes.conf"))
	if err != nil || string(actual) != catalog {
		t.Fatal("route catalog changed during installation preparation")
	}
}

func TestPanelExitRegistrationAndAutomaticPolicyPublication(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, ".state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "key")
	err = os.WriteFile(key, []byte(hex.EncodeToString(private)), 0600)
	if err != nil {
		t.Fatal(err)
	}
	exits, err := configurePolicies(root, key, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	update := func(status string) {
		t.Helper()
		rows := "allowed:u1111111111111111:secret:" + status + ":2026-12-01:feed-token:direct\n" +
			"other:u2:other-secret:enabled:2026-12-01::direct\n"
		err := nodepolicy.WritePrivate(filepath.Join(state, "users"), []byte(rows))
		if err != nil {
			t.Fatal(err)
		}
	}
	update("enabled")

	const id = "exit-b"
	handler := (&panel{policies: exits}).handler("example.test", "")
	unauthed := httptest.NewRequest(http.MethodPost, "http://example.test/setup/exits/"+id, strings.NewReader(`{"users":["allowed"]}`))
	unauthed.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, unauthed)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unprotected exit registration: %d", response.Code)
	}
	register := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/setup/exits/"+id, strings.NewReader(`{"users":["allowed"]}`))
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		exits.register(w, r)
		return w
	}
	response = register()
	if response.Code != http.StatusCreated {
		t.Fatalf("registration status %d", response.Code)
	}
	var selected struct{ Token string }
	err = json.Unmarshal(response.Body.Bytes(), &selected)
	if err != nil || len(selected.Token) != 64 || register().Code != http.StatusConflict {
		t.Fatal("invalid or repeatable registration")
	}

	relayPort := ""
	reportedFloor, reportedDigest := "", ""
	fetch := func(token, ack string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://example.test/exit-policy/"+id, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Applied-Policy", ack)
		r.Header.Set("X-Relay-Gateway-Port", relayPort)
		r.Header.Set("X-OREM-Policy-High-Water", reportedFloor)
		r.Header.Set("X-OREM-Policy-Digest", reportedDigest)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if fetch("wrong", "0").Code != http.StatusForbidden {
		t.Fatal("wrong token fetched policy")
	}
	exit := t.TempDir()
	apply := func(ack string, want uint64) []byte {
		t.Helper()
		w := fetch(selected.Token, ack)
		if w.Code != http.StatusOK {
			t.Fatalf("policy HTTP %d", w.Code)
		}
		snapshot, err := nodepolicy.Apply(exit, id, public, w.Body.Bytes())
		if err != nil || snapshot.Version != want {
			t.Fatalf("apply: version %d, error %v", snapshot.Version, err)
		}
		return w.Body.Bytes()
	}
	first := apply("0", 1)
	if !bytes.Equal(first, apply("1", 1)) {
		t.Fatal("unchanged credentials created a new policy")
	}
	update("disabled")
	apply("1", 2)
	apply("2", 2)
	registry, err := os.ReadFile(filepath.Join(exit, "users"))
	if err != nil || !bytes.Contains(registry, []byte(":disabled:")) ||
		bytes.Contains(registry, []byte("other-secret")) || bytes.Contains(registry, []byte("feed-token")) {
		t.Fatal("wrong exit registry")
	}
	record, err := fleet.Load(exits.dir, id)
	if err != nil || record.Applied != 2 || record.TokenHash == selected.Token {
		t.Fatal("wrong persisted registration state")
	}
	relayPort = "17442"
	apply("2", 3)
	record, err = fleet.Load(exits.dir, id)
	if err != nil || record.RelayPort != 17442 || record.RelayVersion != 3 || record.Applied != 2 {
		t.Fatal("relay capability must wait for the signed policy acknowledgement")
	}
	apply("3", 3)
	reader := nodepolicy.InstalledPolicy{Dir: exit, Node: id, Key: public}
	snapshot, err := reader.Read()
	if err != nil || len(snapshot.RelayControl) != 64 || snapshot.RelayControl != record.RelayControl {
		t.Fatal("exit did not install its private relay control token")
	}

	configPath := filepath.Join(state, "routes.conf")
	config := []byte("# exit-route remote-direct exit-b remote.example.com u1111111111111111\n")
	if err = os.WriteFile(configPath, config, 0600); err != nil {
		t.Fatal(err)
	}
	stage := &stagedReconnect{exitID: id, routes: []string{"entry-a"}, grants: map[string]string{"entry-a": "*"}}
	exits.staged = stage
	apply("3", 4)
	record, err = fleet.Load(exits.dir, id)
	if err != nil || record.Applied != 3 || stage.version != 4 {
		t.Fatal("publishing prepared policy must not count as acknowledgement")
	}
	apply("4", 4)
	record, err = fleet.Load(exits.dir, id)
	if err != nil || record.Applied != 4 {
		t.Fatal("exit did not acknowledge the staged policy")
	}
	active, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(active, config) {
		t.Fatal("staging changed the active routes")
	}
	// Lose the controller during a staged verification. Its durable marker
	// must keep new verifications blocked until the exit removes staged access.
	marker := filepath.Join(exits.dir, id+".stage")
	if err = nodepolicy.WritePrivate(marker, []byte("interrupted")); err != nil {
		t.Fatal(err)
	}
	exits, err = configurePolicies(root, key, "example.test")
	if err != nil || !exits.recovering[id] || exits.staged != nil {
		t.Fatal("interrupted Setup verification was not recovered safely", err)
	}
	handler = (&panel{policies: exits}).handler("example.test", "")
	apply("4", 5)
	snapshot, err = reader.Read()
	if err != nil || len(snapshot.RelayRoutes) != 0 {
		t.Fatal("aborting the move kept the staged route active")
	}
	if !exits.recovering[id] {
		t.Fatal("publishing the recovery policy counted as confirmation")
	}
	apply("5", 5)
	if exits.recovering[id] {
		t.Fatal("confirmed recovery did not release Setup")
	}
	// Restore an older controller snapshot while the enrolled exit has
	// observed a higher signed revision. Explicit recovery advances the floor.
	if err = nodepolicy.WritePrivate(filepath.Join(exits.dir, controller.PolicyRecoveryFile), []byte(`{"exit-b":true}`)); err != nil {
		t.Fatal(err)
	}
	exits, err = configurePolicies(root, key, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	handler = (&panel{policies: exits}).handler("example.test", "")
	reportedFloor, reportedDigest = "9", strings.Repeat("a", 64)
	recovered := apply("9", 10)
	reportedFloor, reportedDigest = "10", nodepolicy.Digest(recovered)
	apply("10", 10)
	if exits.policyRecovery[id] {
		t.Fatal("confirmed restored policy did not end recovery mode")
	}
}

func TestRelayPolicyKeepsAccessRegistryPrivateAndTracksAppliedUpstream(t *testing.T) {
	dir := t.TempDir()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodes := &policyService{dir: dir, key: key, registry: filepath.Join(dir, "users")}
	const id = "relay-server"
	const token = "relay-only-token"
	config := &nodepolicy.RelayConfig{Route: "via-a", Upstream: "before.example.test:17442"}
	record := fleet.Record{TokenHash: hashExitToken(token), Relay: config}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(fleet.RecordPath(nodes.dir, id), data, 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(nodes.registry, []byte("private fixture registry"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	local := t.TempDir()
	poll := func(ack string) nodepolicy.Snapshot {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/exit-policy/"+id, nil)
		r.SetPathValue("id", id)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Applied-Policy", ack)
		r.Header.Set("X-Relay-Gateway-Port", "17442")
		w := httptest.NewRecorder()
		nodes.serve(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("poll returned %d", w.Code)
		}
		snapshot, err := nodepolicy.Apply(local, id, public, w.Body.Bytes())
		if err != nil || snapshot.Registry != "" || snapshot.RelayControl != "" || len(snapshot.RelayRoutes) != 0 {
			t.Fatalf("relay policy included exit data or was invalid: %v", err)
		}
		return snapshot
	}
	first := poll("0")
	if first.Version != 1 || first.Relay == nil || first.Relay.Route != config.Route ||
		first.Relay.Upstream != config.Upstream || first.Relay.Address != "" ||
		first.Relay.Prepare != nil || len(first.Relay.ListenerPlans()) != 0 {
		t.Fatal("relay did not receive its initial configuration")
	}
	poll("1")
	update := func(expected string) int {
		t.Helper()
		body := strings.NewReader(`{"expected":"` + expected + `","upstream":"after.example.test:17442"}`)
		r := httptest.NewRequest(http.MethodPost, "/setup/relays/"+id+"/upstream", body)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		nodes.setRelayUpstream(w, r)
		return w.Code
	}
	if update("stale.example.test:17442") != http.StatusConflict || update(config.Upstream) != http.StatusNoContent {
		t.Fatal("upstream update did not check its expected value")
	}
	pending, err := nodes.statuses()
	if err != nil || len(pending) != 1 || !pending[0].Pending || pending[0].ActiveUpstream != config.Upstream {
		t.Fatal("desired upstream was displayed as already active")
	}
	second := poll("1")
	if second.Version != 2 || second.Relay.Upstream != "after.example.test:17442" {
		t.Fatal("relay update did not get a new signed version")
	}
	poll("2")
	applied, err := nodes.statuses()
	if err != nil || len(applied) != 1 || applied[0].Pending || applied[0].ActiveUpstream != second.Relay.Upstream {
		t.Fatal("applied upstream did not follow the acknowledgement")
	}
	poll("0")
	unrestored, err := nodes.statuses()
	if err != nil || len(unrestored) != 1 || !unrestored[0].Pending || unrestored[0].Applied != 0 || unrestored[0].ActiveUpstream != "" {
		t.Fatal("a failed local restore was displayed as healthy")
	}
	poll("2")

	record, err = fleet.Load(nodes.dir, id)
	if err != nil {
		t.Fatal(err)
	}
	record.Relay.Prepare = &nodepolicy.RelayIdentityPlan{ID: "fixture-preparation", Token: "private-invitation", ServerName: "target.example.test"}
	record.PreparationExpires = time.Now().Add(time.Minute)
	data, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(fleet.RecordPath(nodes.dir, id), data, 0600)
	if err != nil {
		t.Fatal(err)
	}
	prepared := poll("2")
	if prepared.Version != 3 || prepared.Relay.Prepare == nil || prepared.Relay.Prepare.Token != "private-invitation" {
		t.Fatal("preparation did not reach the private relay channel")
	}
	list, err := nodes.statuses()
	if err != nil || len(list) != 1 || list[0].Relay.Prepare != nil || list[0].PreparingFor != "target.example.test" {
		t.Fatal("inventory leaked the invitation or lost the target status")
	}
	completed := poll("3")
	if completed.Version != 4 || completed.Relay.Prepare != nil || completed.Relay.Upstream != second.Relay.Upstream {
		t.Fatal("acknowledgement retained the invitation or changed the active address")
	}
	list, err = nodes.statuses()
	if err != nil || len(list) != 1 || list[0].PreparedFor != "target.example.test" {
		t.Fatal("inventory did not report the prepared destination")
	}
}

func TestListenerPolicyRequiresRelayPortCapability(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodes := &policyService{dir: t.TempDir(), key: key}
	const id = "relay-server"
	const token = "relay-only-token"
	record := fleet.Record{TokenHash: hashExitToken(token), Relay: &nodepolicy.RelayConfig{
		Route: "via-a", Upstream: "primary.example.test:17442",
		Listener: &nodepolicy.RelayListenerPlan{Route: "via-b", Port: 18443},
	}}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fleet.RecordPath(nodes.dir, id), data, 0600); err != nil {
		t.Fatal(err)
	}
	poll := func(ports string) int {
		r := httptest.NewRequest(http.MethodGet, "/exit-policy/"+id, nil)
		r.SetPathValue("id", id)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Relay-Listen-Ports", ports)
		w := httptest.NewRecorder()
		nodes.serve(w, r)
		return w.Code
	}
	if poll("") != http.StatusConflict || poll("18444") != http.StatusConflict {
		t.Fatal("master offered a listener plan to a relay without the requested port")
	}
	if poll("18443,18444") != http.StatusOK {
		t.Fatal("relay did not receive the listener plan for its enabled port")
	}
}

func TestManagedListenerStageOnlyGrantsProbeAccount(t *testing.T) {
	dir := t.TempDir()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodes := &policyService{dir: dir, key: key, registry: filepath.Join(dir, "users")}
	const id = "remote"
	record := fleet.Record{TokenHash: hashExitToken("fixture-token")}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fleet.RecordPath(nodes.dir, id), data, 0600); err != nil {
		t.Fatal(err)
	}
	const user = "regular:u1111111111111111:example:enabled:::\n"
	if err := os.WriteFile(nodes.registry, []byte(user), 0600); err != nil {
		t.Fatal(err)
	}
	const routes = "# exit-route via-exit remote exit.example.com u1111111111111111\n"
	if err := os.WriteFile(filepath.Join(dir, "routes.conf"), []byte(routes), 0600); err != nil {
		t.Fatal(err)
	}
	probe, err := newRouteProbe("new-route")
	if err != nil {
		t.Fatal(err)
	}
	nodes.staged = &stagedReconnect{
		exitID: id, routes: []string{"new-route"}, grants: map[string]string{"new-route": ""},
		probeRegistry: probe.registry,
	}
	poll := func() nodepolicy.Snapshot {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/exit-policy/"+id, nil)
		r.SetPathValue("id", id)
		r.Header.Set("Authorization", "Bearer fixture-token")
		r.Header.Set("X-Relay-Gateway-Port", "17442")
		w := httptest.NewRecorder()
		nodes.serve(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("exit policy returned %d", w.Code)
		}
		snapshot, err := nodepolicy.Apply(t.TempDir(), id, public, w.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	staged := poll()
	if !strings.Contains(staged.Registry, probe.registry) || !strings.Contains(staged.Registry, "u1111111111111111:example:enabled:::direct\n") {
		t.Fatal("staged policy did not isolate the probe from regular profiles")
	}
	if !slices.Contains(staged.RelayRoutes, "new-route") {
		t.Fatal("gateway does not know the staged route ID")
	}
	saved, err := os.ReadFile(filepath.Join(dir, "routes.conf"))
	if err != nil || string(saved) != routes {
		t.Fatal("staging changed the route registry before verification")
	}

	nodes.staged = nil
	unstaged := poll()
	if strings.Contains(unstaged.Registry, probe.login) || slices.Contains(unstaged.RelayRoutes, "new-route") {
		t.Fatal("probe access survived releasing staging")
	}
}

func TestManagedListenerRenewsExpiredInvitationAndReleasesIdentity(t *testing.T) {
	dir := t.TempDir()
	store := enrollment.Store(filepath.Join(dir, "enrollment"))
	now := time.Now()
	oldToken, err := store.Invite("test-route", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	exits := &policyService{dir: dir, seen: map[string]time.Time{"relay-node": now}}
	record := fleet.Record{MultiListener: true, ListenerPorts: "29451", Relay: &nodepolicy.RelayConfig{}}
	record.AddListener(nodepolicy.RelayListenerPlan{
		Route: "test-route", Port: 29451,
		Identity: nodepolicy.RelayIdentityPlan{ID: "existing-generation", Gateway: "exit.example:8443", Token: oldToken},
	}, "local")
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodepolicy.WritePrivate(fleet.RecordPath(exits.dir, "relay-node"), data); err != nil {
		t.Fatal(err)
	}
	local := &relayEnrollment{store: store}
	target := relayExit{local: local}
	draft := listenerDraft{ID: "test-route", ExitID: "local"}
	if err := exits.queueListener(t.Context(), "relay-node", 29451, draft, target, "exit.example:8443"); err != nil {
		t.Fatal(err)
	}
	current, err := fleet.Load(exits.dir, "relay-node")
	if err != nil {
		t.Fatal(err)
	}
	listener, _ := current.ListenerAt(29451)
	if listener == nil || listener.Identity.ID != "existing-generation" || listener.Identity.Token == oldToken {
		t.Fatal("renewing an invitation must keep the listener generation and change its token")
	}
	if _, err := store.Claim(listener.Identity.Token, time.Now()); err != nil {
		t.Fatal(err)
	}
	key := []byte("public key fixture")
	if err := store.Register(draft.ID, key); err != nil {
		t.Fatal(err)
	}
	app := &panel{policies: exits, enrollment: local}
	for range 2 {
		if err := app.releaseRouteListeners(t.Context(), "relay-node", draft.ID); err != nil {
			t.Fatal(err)
		}
	}
	current, err = fleet.Load(exits.dir, "relay-node")
	if err != nil || len(current.Relay.ListenerPlans()) != 0 || store.Check(draft.ID, key) {
		t.Fatalf("release retained a reservation or peer: %v", err)
	}
	if _, err := store.Invite(draft.ID, time.Now()); err != nil {
		t.Fatalf("retired route ID cannot be reused: %v", err)
	}
}

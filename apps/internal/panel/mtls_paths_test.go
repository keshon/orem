package panel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/controller/routing"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestTCPNeighborsAdoptedMasterDoesNotUsePolicyHostname(t *testing.T) {
	dir := t.TempDir()
	p := &policyService{dir: dir, registry: filepath.Join(dir, "users"), publicHost: "controller.test"}
	record := fleet.Record{Node: &fleet.Node{ExitHost: "exit.test", GatewayName: "gateway.test"}}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "master"), raw); err != nil {
		t.Fatal(err)
	}
	for _, binding := range []string{"", "# master-exit master exit.test\n"} {
		if err := os.WriteFile(filepath.Join(dir, "routes.conf"), []byte(binding+"pilot 192.0.2.10:31000 192.0.2.20:31000\n"), 0600); err != nil {
			t.Fatal(err)
		}
		peers, err := p.tcpNeighbors("master")
		if err != nil || !slices.Equal(peers, []netip.Addr{netip.MustParseAddr("192.0.2.20")}) {
			t.Fatalf("master catalog neighbors: %v %v", peers, err)
		}
	}
}

func TestStreamMigrationPreservesReservationsAndLimitsWireGuardToUDP(t *testing.T) {
	dir := t.TempDir()
	_, keyPair, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &policyService{dir: dir, registry: filepath.Join(dir, "users"), key: keyPair}
	ids := []string{"entry", "middle", "exit"}
	public := []string{"192.0.2.10", "192.0.2.20", "192.0.2.30"}
	private := []string{"10.247.1.2", "10.247.1.3", "10.247.1.4"}
	key := "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for i, id := range ids {
		record := fleet.Record{Applied: 1, Published: 1, SupportsMTLS: true, Relay: &nodepolicy.RelayConfig{Route: id, Listeners: []nodepolicy.RelayListenerPlan{{Route: "path", Identity: nodepolicy.RelayIdentityPlan{ID: "generation"}}}}, Node: &fleet.Node{Address: netip.MustParseAddr(public[i]), PrivateAddress: netip.MustParseAddr(private[i]), LinkPort: 29546, GatewayPort: 17442, PublicKey: key}}
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range ids[:2] {
		_, _, err = nodepolicy.UpdateSnapshot(filepath.Join(dir, id+".policy"), nodepolicy.Snapshot{Node: id, Relay: &nodepolicy.RelayConfig{Route: id, Listeners: []nodepolicy.RelayListenerPlan{{Route: "path", MTLS: true, Identity: nodepolicy.RelayIdentityPlan{ID: "generation"}}}}}, keyPair)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range ids[:2] {
		r, err := fleet.Load(p.dir, id)
		if err != nil || !p.acknowledgeMTLS(id, &r, 1) {
			t.Fatalf("acknowledgement for %s: %v", id, err)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw); err != nil {
			t.Fatal(err)
		}
	}
	err = p.saveLinks(map[string][]string{"path": ids})
	if err != nil {
		t.Fatal(err)
	}
	hops := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:31000"), netip.MustParseAddrPort("192.0.2.20:31000")}
	path := routing.HysteriaPath{Route: "path", Exit: "exit", Nodes: ids, Hops: hops, Engine: nodepolicy.Engine{Route: "path", CredentialRoute: "stable", HysteriaPort: 30000}, Public: stackstate.HysteriaConfig{HysteriaPort: 31001}, Forwards: make(map[string][]nodepolicy.Forward)}
	for i, id := range ids[:2] {
		bind := netip.MustParseAddr(private[i])
		if i == 0 {
			bind = hops[0].Addr()
		}
		target := netip.MustParseAddr(private[i+1])
		path.Forwards[id] = []nodepolicy.Forward{
			{Route: "path", Bind: netip.AddrPortFrom(bind, 31001), Target: netip.AddrPortFrom(target, 30000)},
			{Route: "path", Bind: netip.AddrPortFrom(bind, 31002), Target: netip.AddrPortFrom(target, 30001)},
			{Route: "path", Bind: netip.AddrPortFrom(bind, 31001), Target: netip.AddrPortFrom(target, 30000), UDP: true},
		}
	}
	err = routing.SavePaths(p.dir, map[string]routing.HysteriaPath{"path": path})
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "protocol-paths.json"))
	if err != nil {
		t.Fatal(err)
	}
	paths, err := routing.LoadPaths(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	got := paths["path"]
	if got.Public != path.Public || got.Engine.CredentialRoute != "stable" || got.Engine.HysteriaPort != 30000 {
		t.Fatal("migration changed client parameters, credentials or reserved ports")
	}
	entry := got.ActiveForwards("entry", stackstate.DisabledProtocols(0))
	middle := got.ActiveForwards("middle", stackstate.DisabledProtocols(0))
	if len(entry) != 1 || entry[0] != path.Forwards["entry"][2] || len(middle) != 1 || middle[0] != path.Forwards["middle"][2] {
		t.Fatal("TCP and UDP plans are not independent")
	}
	config := &nodepolicy.RelayConfig{Route: "middle", Address: public[1], Listener: &nodepolicy.RelayListenerPlan{Route: "path", Port: 31000, Bind: private[1], ForwardTo: private[2] + ":17442", Identity: nodepolicy.RelayIdentityPlan{ID: "same-generation"}}}
	stream, err := p.mtlsRelayPlan("middle", config)
	if err != nil {
		t.Fatal(err)
	}
	plan := stream.Listeners[0]
	if !plan.MTLS || plan.Bind != "" || plan.ForwardTo != public[2]+":17442" || plan.Peer.String() != public[0] || plan.Identity.ID != "same-generation" || config.Listener.Bind != private[1] {
		t.Fatal("transit conversion changed identity or retained a private TCP dependency")
	}
	// An entry's extra TCP listeners cannot precede its mTLS identity assignment.
	entryRecord, err := fleet.Load(p.dir, "entry")
	if err != nil {
		t.Fatal(err)
	}
	savedRelay := entryRecord.Relay
	entryRecord.Relay = nil
	entryRaw, err := json.Marshal(entryRecord)
	if err != nil {
		t.Fatal(err)
	}
	err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "entry"), entryRaw)
	if err != nil {
		t.Fatal(err)
	}
	pending, _, err := p.protocolPolicy("entry")
	if err != nil || slices.ContainsFunc(pending, func(plan nodepolicy.Forward) bool { return plan.Service != 0 }) {
		t.Fatal("premature TCP service publication", pending, err)
	}
	entryRecord.Relay = savedRelay
	entryRaw, err = json.Marshal(entryRecord)
	if err != nil {
		t.Fatal(err)
	}
	err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "entry"), entryRaw)
	if err != nil {
		t.Fatal(err)
	}
	// Hysteria disabled: both paths are now TCP-only and need no WireGuard peers.
	err = os.WriteFile(filepath.Join(dir, "routes.conf"), []byte("# disabled-protocols hysteria2\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	record, err := fleet.Load(p.dir, "middle")
	if err != nil {
		t.Fatal(err)
	}
	links, err := p.linksFor("middle", record)
	if err != nil || len(links.Peers) != 0 {
		t.Fatalf("TCP-only paths still need WireGuard: %v %v", links, err)
	}
	neighbors, err := p.tcpNeighbors("exit")
	if err != nil || !slices.Equal(neighbors, []netip.Addr{netip.MustParseAddr(private[1]), netip.MustParseAddr(public[1])}) {
		t.Fatalf("signed TCP neighbors depend on UDP: %v %v", neighbors, err)
	}
	// Until the entry acknowledges mTLS, preserve all old TCP forwards and the
	// transit's legacy downstream, even when the candidate TCP socket opens.
	entryRecord.MTLSGenerations = nil
	entryRaw, _ = json.Marshal(entryRecord)
	if err := nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "entry"), entryRaw); err != nil {
		t.Fatal(err)
	}
	pendingRelay, err := p.mtlsRelayPlan("middle", config)
	if err != nil || pendingRelay.Listeners[0].LegacyForwardTo != config.Listener.ForwardTo {
		t.Fatal("old transit downstream lost before entry acknowledgement", err)
	}
	entryRecord.MTLSGenerations = map[string]string{"path": "generation"}
	entryRaw, _ = json.Marshal(entryRecord)
	if err := nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "entry"), entryRaw); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "protocol-paths.json"))
	if err != nil || string(after) != string(before) {
		t.Fatal("reading the new transport rewrote saved reservations")
	}
	// An unrelated policy revision must not revert an acknowledged TCP path.
	record.Published++
	rawRevision, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "middle"), rawRevision)
	if err != nil || !p.mtlsDownstreamReady("path", ids) {
		t.Fatal("ordinary policy update reverted the stream path", err)
	}
	// A mixed-version path stays on the established transport.
	record.SupportsMTLS = false
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	err = nodepolicy.WritePrivate(fleet.RecordPath(p.dir, "middle"), raw)
	if err != nil {
		t.Fatal(err)
	}
}

func TestFleetWriteRetainsRollbackIdentity(t *testing.T) {
	dir := t.TempDir()
	path := fleet.RecordPath(dir, "master")
	raw := `{"node":{"legacyRoot":"/old/stack","gatewayName":"gateway.test","publicKey":"pinned"},"Logins":["member"],"TokenHash":"same"}`
	if err := nodepolicy.WritePrivate(path, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	r, err := fleet.Load(dir, "master")
	if err != nil {
		t.Fatal(err)
	}
	r.Applied++
	if err = fleet.Save(dir, "master", r); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var previous struct {
		Node      struct{ LegacyRoot, GatewayName, PublicKey string }
		Logins    []string
		TokenHash string
	}
	if err = json.Unmarshal(saved, &previous); err != nil || previous.Node.LegacyRoot != "/old/stack" || previous.Node.GatewayName != "gateway.test" || previous.Node.PublicKey != "pinned" || previous.TokenHash != "same" || !slices.Equal(previous.Logins, []string{"member"}) {
		t.Fatal("B cannot recover its fleet identity", err)
	}
}

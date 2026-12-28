package stackstate

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestCatalogPreservesRouteIDsAndPortCodes(t *testing.T) {
	raw := "# exit-route archive remote archive.example.com u1111111111111111\n" +
		"# relay-exit first remote @* 192.0.2.10:443 192.0.2.20:443\n" +
		"# relay-exit second remote @* 192.0.2.10:8443 192.0.2.20:8443\n" +
		"# node-id exit:local MST\n# node-id exit:remote ARC\n# node-id relay:192.0.2.10 A1\n# node-id relay:192.0.2.20 B1\n" +
		"# relay-transports first 29443 29444 29445\n"
	c, err := ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	if c.Names["first"].Profile != "A1-443-B1-ARC" || c.Names["second"].Profile != "A1-8443-B1-ARC" {
		t.Fatal("route code no longer distinguishes the entry ports")
	}
	if _, err := c.Change(nil, "rename", []string{"first", "Renamed"}); err == nil {
		t.Fatal("route renaming must not be supported")
	}
	candidate, err := ParseCatalog(raw+"# label first Ignored old name\n", c.Host, "", c.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Names["first"] != c.Names["first"] || candidate.Relays[0].ID != "first" {
		t.Fatal("legacy labels changed a generated path or route identity")
	}
}

func TestAutomaticPathsUseNodeNamesAndPreserveCredentials(t *testing.T) {
	raw := "# exit-route exit-direct remote exit.example.com u1111111111111111\n" +
		"# relay-exit stable remote @* 192.0.2.10:443\n# label stable Obsolete alias\n" +
		"# node-label relay:192.0.2.10 Humancheck\n# node-label exit:remote Finland\n"
	catalog, err := ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Names["stable"].Caption != "Humancheck › Finland" || catalog.Names["exit-direct"].Caption != "Direct › Finland" {
		t.Fatal("paths must use node names when route codes are absent")
	}
	before, _ := catalog.Route("stable")
	account := Account{Login: "u1111111111111111", Password: strings.Repeat("a", 64), Token: strings.Repeat("b", 64), Status: "enabled", Routes: "stable"}
	next, err := catalog.Change([]Account{account}, "node-label", []string{"relay:192.0.2.10:443", "New name"})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := catalog.ParseCandidate(next)
	if err != nil {
		t.Fatal(err)
	}
	after, ok := updated.Route("stable")
	if !ok || after.ID != before.ID || !slices.Equal(after.Hops, before.Hops) || !account.Allows(after) || updated.Names["stable"].Caption != "New name › Finland" {
		t.Fatal("changing a node name changed route identity or access")
	}
	for _, protocol := range []Protocol{Naive, VLESS, Trojan, Hysteria2} {
		first, err := account.CredentialFor(before, protocol)
		if err != nil {
			t.Fatal(err)
		}
		second, err := account.CredentialFor(after, protocol)
		if err != nil || first != second {
			t.Fatalf("%s credentials changed with the path caption", protocol)
		}
	}
}

func TestAccountChangesKeepSubscriptionAndRouteGrant(t *testing.T) {
	password := strings.Repeat("a", 64)
	token := strings.Repeat("b", 64)
	raw := "legacy:u1111111111111111:" + password + "\n" + "current:u2222222222222222:" + password + ":enabled:2026-01-01:" + token + "\n"
	accounts, err := ParseAccounts(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCatalog("# exit-route remote remote archive.example.com u1111111111111111\n", "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	changed, err := ChangeAccounts(accounts, c, "routes", "current", []string{"remote"}, true)
	if err != nil {
		t.Fatal(err)
	}
	remote, _ := c.Route("remote")
	if !changed[1].Allows(remote) || changed[1].Allows(c.Direct()) {
		t.Fatal("explicit grants do not override the default route membership")
	}
	changed, err = ChangeAccounts(changed, c, "rename", "current", []string{"renamed"}, true)
	if err != nil {
		t.Fatal(err)
	}
	changed, err = ChangeAccounts(changed, c, "password-rotate", "renamed", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if changed[1].Login != accounts[1].Login || changed[1].Token != token || changed[1].Routes != "remote" || changed[1].Password == password {
		t.Fatal("password rotation altered stable account identity, subscription or route grants")
	}
	if _, err = ParseAccounts(Registry(changed)); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptMasterPreservesLegacyRouteIdentity(t *testing.T) {
	raw := "first 192.0.2.10:443\n# label direct Direct Finland\n# node-id exit:local MST\n"
	c, err := ParseCatalog(raw, "master.example.com", "192.0.2.11", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	account := Account{Login: "u1111111111111111", Password: strings.Repeat("a", 64), Status: "enabled", Token: strings.Repeat("b", 64), Routes: "direct,relay,first"}
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(c.Topology())))
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	next, err := c.Change([]Account{account}, "adopt-master", []string{"direct", "master", c.Host, revision, "30000", "30001", "30000", key, "0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	migrated, err := ParseCatalog(next, c.Host, c.legacy, c.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	for _, old := range c.Routes() {
		route, exists := migrated.Route(old.ID)
		if !exists || route.ExitID != "master" || route.Host != old.Host || route.Members != "*" || !account.Allows(route) || !slices.Equal(old.Hops, route.Hops) {
			t.Fatalf("route changed: %+v", route)
		}
		if c.Names[old.ID] != migrated.Names[old.ID] {
			t.Fatal("route display code changed")
		}
		before, _ := account.CredentialFor(old, Naive)
		after, _ := account.CredentialFor(route, Naive)
		if before != after {
			t.Fatal("Naive credentials changed")
		}
	}
	if migrated.Direct().Protocols == nil || migrated.Label("direct") != c.Label("direct") {
		t.Fatal("direct protocols or route label missing")
	}
	if _, err := c.Change(nil, "adopt-master", []string{"direct", "master", c.Host, "stale", "30000", "30001", "30000", key, "0123456789abcdef"}); err == nil {
		t.Fatal("stale adoption accepted")
	}
}

func TestReplaceLegacyRelayPreservesGrantAndIdentity(t *testing.T) {
	raw := "relay 192.0.2.10:443\n# master-exit master master.example.com\n# label relay Existing relay\n"
	catalog, err := ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	account := Account{Login: "u1111111111111111", Password: strings.Repeat("a", 64), Status: "enabled", Token: strings.Repeat("b", 64), Routes: "relay"}
	before, _ := catalog.Route("relay")
	revision := fmt.Sprintf("%x", sha256.Sum256([]byte(catalog.Topology())))
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	next, err := catalog.Change([]Account{account}, "replace-protocols", []string{"relay", "master", "path-next", revision, "31001", "31002", "31001", key, "0123456789abcdef", "192.0.2.10:31000"})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := ParseCatalog(next, catalog.Host, "", catalog.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	after, ok := candidate.Route("relay")
	if !ok || after.Protocols == nil || after.ListenerID() != "path-next" || after.Members != before.Members || after.ExitID != before.ExitID || !account.Allows(after) {
		t.Fatalf("legacy route identity or access changed: %+v", after)
	}
	oldCredential, _ := account.CredentialFor(before, Naive)
	newCredential, _ := account.CredentialFor(after, Naive)
	if oldCredential != newCredential {
		t.Fatal("Naive credentials changed")
	}
}

func TestRenameRelayUsesServerLabelAcrossListenerChanges(t *testing.T) {
	raw := "relay 192.0.2.10:31000\n# node-label relay:192.0.2.10:443 Old\n# node-label relay:192.0.2.10:31000 Temporary\n# node-id relay:192.0.2.10 B2B\n"
	catalog, err := ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	next, err := catalog.Change(nil, "node-label", []string{"relay:192.0.2.10:31000", "Back2bed"})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ParseCatalog(next, catalog.Host, "", catalog.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(updated.NodeLabels, []NamedValue{{"relay:192.0.2.10", "Back2bed"}}) || !slices.Equal(updated.NodeCodes, catalog.NodeCodes) {
		t.Fatal("server label remained tied to a listener or changed its code")
	}
}

func TestNodeCodeLength(t *testing.T) {
	raw := "relay 192.0.2.10:443\n# node-id exit:local MST\n"
	catalog, err := ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}

	const code = "FINLAND12345"
	next, err := catalog.Change(nil, "node-label", []string{"relay:192.0.2.10:443", "Finland", code})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := ParseCatalog(next, catalog.Host, "", catalog.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Names["relay"].Profile != code+"-MST" {
		t.Fatalf("profile = %q", updated.Names["relay"].Profile)
	}

	for _, invalid := range []string{code + "6", "MST"} {
		if _, err := catalog.Change(nil, "node-label", []string{"relay:192.0.2.10:443", "Finland", invalid}); err == nil {
			t.Errorf("accepted node ID %q", invalid)
		}
		if _, err := ParseCatalog(raw+"# node-id relay:192.0.2.10 "+invalid+"\n", catalog.Host, "", catalog.Ingress); err == nil {
			t.Errorf("parsed invalid node ID %q", invalid)
		}
	}
}

func TestEmojiNodeCodes(t *testing.T) {
	catalog, err := ParseCatalog("relay 192.0.2.10:443\n", "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"F", "🇫🇮", "🇫🇮 FINLAND", "🔥", "👩‍💻", "🏳️‍🌈", "ГЕРМАНИЯ", "ger.exit-2", "GER-2", "GER.2"} {
		next, err := catalog.Change(nil, "node-label", []string{"exit:local", "Exit", code})
		if err != nil {
			t.Fatalf("saving %q: %v", code, err)
		}
		updated, err := ParseCatalog(next, catalog.Host, "", catalog.Ingress)
		if err != nil || len(updated.NodeCodes) != 1 || updated.NodeCodes[0].Value != code || updated.Names["relay"].Caption != "192.0.2.10 › "+code {
			t.Fatalf("round trip %q: %v %+v", code, err, updated.NodeCodes)
		}
		_, err = updated.Change(nil, "node-label", []string{"relay:192.0.2.10", "Relay", code})
		if err == nil {
			t.Fatal("duplicate code accepted", code)
		}
	}
	for _, invalid := range []string{"<script>", "AA:BB", "A/B", "A|B", "\u202eFIN", "A\tB", "\x00", "\xff", "\u0301", "🇫🇮🇫🇮🇫🇮🇫🇮🇫🇮🇫🇮🇫🇮"} {
		_, err := catalog.Change(nil, "node-label", []string{"exit:local", "Exit", invalid})
		if err == nil {
			t.Errorf("saved invalid code %q", invalid)
		}
		_, err = ParseCatalog("# node-id exit:local "+invalid+"\n", catalog.Host, "", catalog.Ingress)
		if err == nil {
			t.Errorf("parsed invalid code %q", invalid)
		}
	}
}

func TestMasterCodeAliasRename(t *testing.T) {
	raw := "# master-exit master master.example.com\n# node-label exit:local Original name\n# node-id exit:local FIN\n"
	catalog, err := ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"exit:master", "exit:local"} {
		next, err := catalog.Change(nil, "node-label", []string{id, "New name", "FIN"})
		if err != nil {
			t.Fatal(err)
		}
		updated, err := ParseCatalog(next, catalog.Host, "", catalog.Ingress)
		if err != nil || len(updated.NodeCodes) != 1 || updated.NodeCodes[0] != (NamedValue{"exit:master", "FIN"}) || len(updated.NodeLabels) != 1 || updated.NodeLabels[0] != (NamedValue{"exit:master", "New name"}) {
			t.Fatalf("master alias split its name or code: %+v %+v %v", updated.NodeLabels, updated.NodeCodes, err)
		}
	}
}

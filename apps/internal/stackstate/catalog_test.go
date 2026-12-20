package stackstate

import (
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
	updated, err := c.Change(nil, "rename", []string{"first", "Renamed"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(updated, "# relay-transports first 29443 29444 29445") {
		t.Fatal("existing route metadata was discarded")
	}
	candidate, err := ParseCatalog(updated, c.Host, "", c.Ingress)
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Names["first"] != c.Names["first"] || candidate.Label("first") != "Renamed" {
		t.Fatal("renaming changed route identity")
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

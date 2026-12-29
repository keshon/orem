package profiles

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestLegacyLinksAndSubscriptionMatch(t *testing.T) {
	c, err := stackstate.ParseCatalog("# exit-route archive remote archive.example.com u1111111111111111\n# relay-exit via remote 192.0.2.10:28443\n# label via Long label\n", "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("a", 64)
	token := strings.Repeat("b", 64)
	a := stackstate.ParseAccount("alice:u1111111111111111:" + secret + ":enabled::" + token)
	links, err := ForAccount(c, a, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 3 {
		t.Fatalf("got %d profiles", len(links))
	}
	prefix := "naive+https://" + a.Login + ":" + secret + "@"
	want := []string{prefix + "master.example.com:443#Naive--master.example.com", prefix + "archive.example.com:443#Naive--archive.example.com", prefix + "192.0.2.10:28443?sni=archive.example.com#Naive--192.0.2.10-archive.example.com"}
	for i, link := range links {
		if link.Link != want[i] {
			t.Fatal("generated path or connection details changed")
		}
	}
	feed, err := Feed(c, []stackstate.Account{a}, token)
	if err != nil || len(feed) != len(links) {
		t.Fatal("feed differs from profile selection")
	}
	for i, profile := range feed {
		base, _, _ := strings.Cut(profile.Link, "#")
		wantBase, _, _ := strings.Cut(links[i].Link, "#")
		if base != wantBase || !strings.Contains(profile.Link, "#Naive--") {
			t.Fatal("feed changed more than the profile name")
		}
	}
	a.Routes = "via"
	restricted, err := ForAccount(c, a, "")
	if err != nil || len(restricted) != 1 || restricted[0].Route != "via" {
		t.Fatal("explicit route grant was not applied")
	}
	a.Status = "disabled"
	if _, err = Feed(c, []stackstate.Account{a}, token); err == nil {
		t.Fatal("disabled account still receives feed")
	}
}

func TestSubscriptionProtocolSwitchesAndNames(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	raw := "# exit-route archive remote archive.example.com u1111111111111111\n" +
		"# relay-exit via remote @* 192.0.2.10:443 192.0.2.20:443\n" +
		"# node-id exit:remote GER\n# node-id relay:192.0.2.10 HCH\n# node-id relay:192.0.2.20 ABS\n" +
		fmt.Sprintf("# protocols via 29443 29444 29443 %s 0011223344556677\n", key)
	catalog, err := stackstate.ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	a := stackstate.Account{Name: "alice", Login: "u1111111111111111", Password: strings.Repeat("a", 64), Token: strings.Repeat("b", 64), Status: "enabled", Routes: "via"}
	original, err := Feed(catalog, []stackstate.Account{a}, a.Token)
	if err != nil || len(original) != 2 {
		t.Fatalf("initial feed: %d profiles, %v", len(original), err)
	}
	for _, test := range []struct {
		name     string
		disabled string
		want     []string
	}{
		{"all", "none", []string{"Naive--HCH-ABS-GER", "Hysteria2--HCH-ABS-GER"}},
		{"without-xray", "vless,trojan", []string{"Naive--HCH-ABS-GER", "Hysteria2--HCH-ABS-GER"}},
		{"partial", "trojan,hysteria2", []string{"Naive--HCH-ABS-GER"}},
		{"naive-only", "vless,trojan,hysteria2", []string{"Naive--HCH-ABS-GER"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			next, err := catalog.Change([]stackstate.Account{a}, "protocol-switches", []string{test.disabled})
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := catalog.ParseCandidate(next)
			if err != nil {
				t.Fatal(err)
			}
			feed, err := Feed(candidate, []stackstate.Account{a}, a.Token)
			if err != nil || len(feed) != len(test.want) {
				t.Fatalf("feed has %d profiles, want %d: %v", len(feed), len(test.want), err)
			}
			if test.name == "without-xray" && (feed[0] != original[0] || feed[1] != original[1]) {
				t.Fatal("removing Xray changed a surviving profile")
			}
			manual, err := ForAccount(candidate, a, "via")
			if err != nil || len(manual) != len(feed) {
				t.Fatal("manual profiles do not reflect global switches")
			}
			for i, profile := range feed {
				u, err := url.Parse(profile.Link)
				if err != nil || u.Fragment != test.want[i] {
					t.Fatalf("unexpected subscription name: %v", u)
				}
				if manual[i].Link != profile.Link {
					t.Fatal("manual profile and subscription names differ")
				}
			}
		})
	}
}

func TestTransitionProtocolMetadataSurvivesRollback(t *testing.T) {
	const record = "# protocols via 29443 29444 29445 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 0011223344556677"
	raw := "# disabled-protocols vless,trojan\n# exit-route archive remote archive.example.com u1111111111111111\n# relay-exit via remote 192.0.2.10:28443\n" + record + "\n"
	catalog, err := stackstate.ParseCatalog(raw, "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	a := stackstate.Account{Name: "alice", Login: "u1111111111111111", Password: strings.Repeat("a", 64), Token: strings.Repeat("b", 64), Status: "enabled", Routes: "via"}
	accounts := []stackstate.Account{a}
	before, err := Feed(catalog, accounts, a.Token)
	if err != nil || len(before) != 2 || !strings.Contains(before[1].Link, ":29445") {
		t.Fatalf("transition feed: %v", err)
	}
	for _, disabled := range []string{"hysteria2", "none"} {
		next, err := catalog.Change(accounts, "protocol-switches", []string{disabled})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(next, "# protocols via 29445\n") || !strings.Contains(next, "# disabled-protocols "+disabled+"\n") {
			t.Fatal("catalog was not normalized")
		}
		catalog, err = catalog.ParseCandidate(next)
		if err != nil {
			t.Fatal(err)
		}
	}
	after, err := Feed(catalog, accounts, a.Token)
	if err != nil || len(after) != 2 || before[0] != after[0] || before[1] != after[1] {
		t.Fatalf("subscription changed: %v", err)
	}
}

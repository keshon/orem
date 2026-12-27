package profiles

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestAppearancePreservesEveryConnectionField(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	raw := "# master-exit master exit.example.com\n# node-id exit:local FIN\n# node-id relay:192.0.2.10 HCH\n# node-id relay:192.0.2.20 ABS\npilot 192.0.2.10:31000 192.0.2.20:31000\n" + fmt.Sprintf("# protocols pilot 31001 31002 31001 %s 0011223344556677\n", key)
	catalog, err := stackstate.ParseCatalog(raw, "exit.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	account := stackstate.Account{Name: "alice", Login: "u1111111111111111", Password: strings.Repeat("a", 64), Status: "enabled", Token: strings.Repeat("b", 64)}
	links, err := Feed(catalog, []stackstate.Account{account}, account.Token)
	if err != nil {
		t.Fatal(err)
	}
	original := append([]Profile(nil), links...)
	appearance := Appearance{Title: "Личные маршруты", Format: "{path} · {protocol} / {exit} 🐋 # &"}
	appearance.Apply(catalog, links)
	exports := t.TempDir()
	err = Export(exports, catalog, []stackstate.Account{account}, appearance)
	if err != nil {
		t.Fatal(err)
	}
	for filename, expected := range map[string]string{
		"share-link-route-pilot.txt":              links[1].Link,
		"share-link-protocol-vless-pilot.txt":     links[2].Link,
		"share-link-protocol-trojan-pilot.txt":    links[3].Link,
		"share-link-protocol-hysteria2-pilot.txt": links[4].Link,
	} {
		raw, err := os.ReadFile(filepath.Join(exports, account.Name, filename))
		if err != nil || strings.TrimSpace(string(raw)) != expected {
			t.Fatal("generated file and subscription names differ", filename, err)
		}
	}
	for i, profile := range links {
		before, _, _ := strings.Cut(original[i].Link, "#")
		after, _, _ := strings.Cut(profile.Link, "#")
		if before != after || profile.Route != original[i].Route || profile.Endpoint != original[i].Endpoint || profile.Protocol != original[i].Protocol {
			t.Fatal("appearance changed connection data")
		}
		parsed, err := url.Parse(profile.Link)
		if err != nil || !strings.HasSuffix(parsed.Fragment, "/ FIN 🐋 # &") {
			t.Fatalf("fragment escaping: %v %v", parsed, err)
		}
		if profile.Route == "pilot" && !strings.HasPrefix(parsed.Fragment, "HCH-ABS-FIN · ") {
			t.Fatal("path order changed", parsed.Fragment)
		}
		if profile.Route == "direct" && !strings.HasPrefix(parsed.Fragment, "FIN · ") {
			t.Fatal("direct path is not exit code", parsed.Fragment)
		}
	}
	defaults := Appearance{}
	defaults.Apply(catalog, links)
	for i := range links {
		if links[i] != original[i] {
			t.Fatal("reset did not restore original feed")
		}
	}
	// Substituted values are literal, even if a node name contains a variable.
	if appearance.Name(NameExample{Protocol: "VLESS", Path: "{exit}", Exit: "FIN"}) != "{exit} · VLESS / FIN 🐋 # &" {
		t.Fatal("recursive substitution")
	}
}

func TestAppearanceValidation(t *testing.T) {
	for _, test := range []struct{ title, format, field string }{
		{"OREM", DefaultFormat, ""}, {"Мой VPN", "{exit} · {protocol}", ""}, {"OREM", "Same name", ""},
		{"", DefaultFormat, "title"}, {"OREM\r\nX-Test: yes", DefaultFormat, "title"}, {strings.Repeat("я", 65), DefaultFormat, "title"},
		{"OREM", " ", "format"}, {"OREM", "{unknown}", "format"}, {"OREM", "{path", "format"}, {"OREM", "{path}}", "format"}, {"OREM", "x\ny", "format"}, {"OREM", strings.Repeat("x", 129), "format"},
	} {
		appearance := Appearance{Title: test.title, Format: test.format}
		if got := appearance.InvalidField(); got != test.field {
			t.Fatalf("%q %q: field %q, want %q", test.title, test.format, got, test.field)
		}
	}
}

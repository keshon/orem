package profiles

import (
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
	want := []string{prefix + "master.example.com:443#NaiveProxy-alice", prefix + "archive.example.com:443#archive%20NaiveProxy", prefix + "192.0.2.10:28443?sni=archive.example.com#%4C%6F%6E%67%20%6C%61%62%65%6C"}
	for i, link := range links {
		if link.Link != want[i] {
			t.Fatal("legacy profile changed")
		}
	}
	feed, err := Feed(c, []stackstate.Account{a}, token)
	if err != nil || Links(feed) != Links(links) {
		t.Fatal("feed differs from profile selection")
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

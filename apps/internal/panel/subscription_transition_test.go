package panel

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestSubscriptionTransition(t *testing.T) {
	p := &panel{root: t.TempDir()}
	catalog, err := stackstate.ParseCatalog("", "master.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	catalog.Master = catalog.Direct()
	catalog.Master.Protocols = &stackstate.ProtocolProfiles{HysteriaPort: 31000}
	user := stackstate.ParseAccount("alice:u1111111111111111:" + strings.Repeat("a", 64) + ":enabled::" + strings.Repeat("b", 64))
	stack := stackstate.Stack{Catalog: catalog, Accounts: []stackstate.Account{user}}
	path := p.subscriptionPreferencesPath(user.Login)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	next, err := stackstate.ParseDisabledProtocols("vless,trojan")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		hidden string
		want   []string
	}{
		{`["naive+https","hysteria2"]`, []string{"alice"}},
		{`["naive+https"]`, nil},
		{`["hysteria2"]`, nil},
		{`["naive+https","vless","trojan","hysteria2"]`, nil},
	} {
		if err := os.WriteFile(path, []byte(test.hidden), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := p.emptySubscriptions(stack, next)
		if err != nil || !slices.Equal(got, test.want) {
			t.Fatalf("%s: %v %v", test.hidden, got, err)
		}
	}
}

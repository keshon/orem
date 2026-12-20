package controller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedExitUsesItsRouteGrant(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users")
	config := "# exit-route other-exit remote exit.example.com u1111111111111111,u2222222222222222,u3333333333333333\n" +
		"# relay-exit via-b remote 192.0.2.10:443\n" +
		"# relay-exit second remote @u3333333333333333 192.0.2.11:443\n"
	err := os.WriteFile(filepath.Join(dir, "routes.conf"), []byte(config), 0600)
	if err != nil {
		t.Fatal(err)
	}
	registry := "allowed:u1111111111111111:secret-one:enabled:::other-exit\n" +
		"relay:u2222222222222222:secret-two:enabled:::via-b\n" +
		"all:u3333333333333333:secret-three:enabled::\n" +
		"unregistered:u4444444444444444:secret-four:enabled::\n" +
		"newrelay:u5555555555555555:secret-five:enabled:::second\n" +
		"newdirect:u6666666666666666:secret-six:enabled:::other-exit\n"
	routes, err := ReadExitRoutes(path)
	if err != nil {
		t.Fatal(err)
	}
	relayEnabled := routes["remote"].Project(registry, true)
	want := "allowed:u1111111111111111:secret-one:enabled:::direct\n" +
		"relay:u2222222222222222:secret-two:enabled:::via-b\n" +
		"all:u3333333333333333:secret-three:enabled:::direct,via-b,second\n" +
		"newrelay:u5555555555555555:secret-five:enabled:::second\n" +
		"newdirect:u6666666666666666:secret-six:enabled:::direct\n"
	if relayEnabled != want {
		t.Fatal("exit did not receive its own direct and relay grants")
	}
	if strings.Contains(routes["remote"].Project(registry, false), "via-b") {
		t.Fatal("exit without relay ingress received a relay grant")
	}
	if routes["before-routes"].Project(registry, true) != registry {
		t.Fatal("unattached node policy changed")
	}
}

func TestMasterProjectionKeepsGrants(t *testing.T) {
	routes, err := ParseExitRoutes("first 192.0.2.10:443\n# master-exit native master.example.com\n")
	if err != nil {
		t.Fatal(err)
	}
	registry := "direct:u1111111111111111:secret-one:enabled:::direct\n" +
		"relay:u2222222222222222:secret-two:enabled:::first\n" +
		"all:u3333333333333333:secret-three:enabled::\n"
	want := strings.Replace(registry, "enabled::\n", "enabled:::direct,first\n", 1)
	if got := routes["native"].Project(registry, true); got != want {
		t.Fatalf("master projection changed grants: %q", got)
	}
}

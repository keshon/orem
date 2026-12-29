package ingress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/registration"
)

func TestTraefikFileProvider(t *testing.T) {
	dir := t.TempDir()
	raw := `{"Config":{"Env":["TRAEFIK_ENTRYPOINTS_WEB_ADDRESS=:80","TRAEFIK_ENTRYPOINTS_WEBSECURE_ADDRESS=:443","TRAEFIK_PROVIDERS_FILE_DIRECTORY=/dynamic","TRAEFIK_PROVIDERS_FILE_WATCH=true"]},"Mounts":[{"Type":"bind","Destination":"/dynamic","Source":` + strconv.Quote(dir) + `}],"NetworkSettings":{"Ports":{"80/tcp":[{"HostPort":"80"}],"443/tcp":[{"HostPort":"443"}]},"Networks":{"proxy":{"Gateway":"172.18.0.1"}}}}`
	var c container
	err := json.Unmarshal([]byte(raw), &c)
	if err != nil {
		t.Fatal(err)
	}
	config, err := c.ingress()
	if err != nil {
		t.Fatal(err)
	}
	if config.HTTPEntry != "web" || config.HTTPSEntry != "websecure" {
		t.Fatal(config)
	}
	r := registration.Config{ID: "archive", ExitHost: "archive.example.com"}
	created, err := config.Publish(r)
	if err != nil || !created {
		t.Fatalf("initial publish: created=%t, err=%v", created, err)
	}
	created, err = config.Publish(r)
	if err != nil || created {
		t.Fatalf("repeat publish: created=%t, err=%v", created, err)
	}
	content, err := os.ReadFile(filepath.Join(dir, "orem-archive.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "passthrough = true") || !strings.Contains(string(content), "172.18.0.1:28443") {
		t.Fatal("missing private TLS passthrough")
	}
	r.ExitHost = "other.example.com"
	if _, err = config.Publish(r); err == nil {
		t.Fatal("existing ingress was overwritten")
	}
}

func TestTraefikACMECoexistence(t *testing.T) {
	for _, test := range []struct {
		name string
		env  []string
		cmd  []string
		fail bool
	}{
		{name: "http challenge", env: []string{"TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_HTTPCHALLENGE_ENTRYPOINT=web"}},
		{name: "tls challenge disabled", env: []string{"TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_TLSCHALLENGE=false"}},
		{name: "tls challenge blocked", env: []string{"TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_TLSCHALLENGE=true"}, fail: true},
		{name: "http bypass is insufficient", env: []string{"TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_TLSCHALLENGE=true", "TRAEFIK_ENTRYPOINTS_WEB_ALLOWACMEBYPASS=true"}, fail: true},
		{name: "tls bypass", env: []string{"TRAEFIK_CERTIFICATESRESOLVERS_LE_ACME_TLSCHALLENGE=true", "TRAEFIK_ENTRYPOINTS_WEBSECURE_ALLOWACMEBYPASS=true"}},
		{name: "bare flag", cmd: []string{"--certificatesresolvers.le.acme.tlschallenge"}, fail: true},
		{name: "flags", cmd: []string{"--certificatesresolvers.le.acme.tlschallenge=true", "--entrypoints.websecure.allowacmebypass=true"}},
		{name: "flag overrides env", env: []string{"TRAEFIK_ENTRYPOINTS_WEBSECURE_ALLOWACMEBYPASS=true"}, cmd: []string{"--certificatesresolvers.le.acme.tlschallenge=true", "--entrypoints.websecure.allowacmebypass=false"}, fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			raw := `{"Config":{"Env":["TRAEFIK_ENTRYPOINTS_WEB_ADDRESS=:80","TRAEFIK_ENTRYPOINTS_WEBSECURE_ADDRESS=:443","TRAEFIK_PROVIDERS_FILE_DIRECTORY=/dynamic"]},"Mounts":[{"Type":"bind","Destination":"/dynamic","Source":` + strconv.Quote(dir) + `}],"NetworkSettings":{"Ports":{"80/tcp":[{"HostPort":"80"}],"443/tcp":[{"HostPort":"443"}]},"Networks":{"proxy":{"Gateway":"172.18.0.1"}}}}`
			var c container
			err := json.Unmarshal([]byte(raw), &c)
			if err != nil {
				t.Fatal(err)
			}
			c.Config.Env = append(c.Config.Env, test.env...)
			c.Config.Cmd = test.cmd
			config, err := c.ingress()
			if test.fail {
				if err == nil || !strings.Contains(err.Error(), "entryPoints.websecure.allowACMEByPass") {
					t.Fatalf("expected actionable TLS-ALPN conflict, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, route, err := config.routeConfig(registration.Config{ID: "exit", ExitHost: "exit.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(route, "acme-http@internal") || strings.Contains(route, "acme-challenge") || strings.Contains(route, "allowACMEByPass") {
				t.Fatal("OREM must not alter Traefik HTTP-01 ownership")
			}
		})
	}
}

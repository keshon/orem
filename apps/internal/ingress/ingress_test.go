package ingress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/nodes"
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
	r := nodes.Registration{ID: "archive", ExitHost: "archive.example.com"}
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

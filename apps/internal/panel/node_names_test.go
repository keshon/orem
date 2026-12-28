package panel

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestNodeRenamePersistsIndependentNameAndCode(t *testing.T) {
	root := t.TempDir()
	err := os.Mkdir(filepath.Join(root, ".state"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	registry := "alice:u1111111111111111:" + strings.Repeat("a", 64) + ":enabled:2026-01-01:" + strings.Repeat("b", 64) + "\n"
	for name, raw := range map[string]string{
		".env":         "NAIVE_DOMAIN=proxy.example.com\n",
		".state/users": registry,
		".state/routes.conf": "# master-exit master proxy.example.com\n# node-label exit:local Master exit\n# node-id exit:local FIN\n" +
			"# exit-route remote-direct netcup-exit exit.example.com u1111111111111111\n# relay-exit via-netcup netcup-exit 192.0.2.10:31000\n" +
			"# node-label exit:netcup-exit Netcup Exit\n# node-id exit:netcup-exit GERMANY2\n" +
			"# node-label relay:192.0.2.10 Humancheck\n# node-id relay:192.0.2.10 HCH\n",
	} {
		err = os.WriteFile(filepath.Join(root, name), []byte(raw), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := stackstate.Read(root)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" {
		t.Skip("fixture validated; controller publication uses the Linux deployment file lock")
	}
	app := &panel{root: root}
	for _, edit := range []struct{ body, id, label, code string }{
		{`{"id":"exit:netcup-exit","label":"Netcup revised","code":"ger.exit-2"}`, "exit:netcup-exit", "Netcup revised", "ger.exit-2"},
		{`{"id":"relay:192.0.2.10:31000","label":"Humancheck revised","code":"hch-2"}`, "relay:192.0.2.10:31000", "Humancheck revised", "hch-2"},
		{`{"id":"exit:master","label":"Master revised","code":"FIN"}`, "exit:master", "Master revised", "FIN"},
		{`{"id":"exit:netcup-exit","label":"Name only"}`, "exit:netcup-exit", "Name only", "ger.exit-2"},
		{`{"id":"exit:netcup-exit","label":"No code","code":""}`, "exit:netcup-exit", "No code", ""},
		{`{"id":"exit:netcup-exit","label":"Emoji exit","code":"🇫🇮-1"}`, "exit:netcup-exit", "Emoji exit", "🇫🇮-1"},
	} {
		response := httptest.NewRecorder()
		app.renameNode(response, httptest.NewRequest(http.MethodPost, "/setup/node-label", strings.NewReader(edit.body)))
		if response.Code != http.StatusNoContent {
			t.Fatalf("saving %s: %d %s", edit.body, response.Code, response.Body)
		}
		topology, err := app.readTopology(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, node := range topology.nodes(nil) {
			if node.ID == edit.id {
				found = true
				if node.Name != edit.label {
					t.Fatalf("reopened name = %q, want %q", node.Name, edit.label)
				}
			}
		}
		key := edit.id
		if strings.HasPrefix(key, "relay:") {
			key = key[:strings.LastIndexByte(key, ':')]
		}
		if !found || topology.NodeIDs[key] != edit.code {
			t.Fatalf("reopened code = %q, want %q; node present: %t", topology.NodeIDs[key], edit.code, found)
		}
		after, err := stackstate.Read(root)
		if err != nil || !reflect.DeepEqual(before.Catalog.Routes(), after.Catalog.Routes()) || !reflect.DeepEqual(before.Accounts, after.Accounts) {
			t.Fatal("editing display metadata changed route identities or accounts", err)
		}
	}
	state := filepath.Join(root, ".state", "routes.conf")
	prior, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	app.renameNode(response, httptest.NewRequest(http.MethodPost, "/setup/node-label", strings.NewReader(`{"id":"exit:netcup-exit","label":"Rejected","code":"FIN"}`)))
	if response.Code != http.StatusConflict {
		t.Fatal("duplicate code accepted", response.Code, response.Body)
	}
	after, err := os.ReadFile(state)
	if err != nil || !bytes.Equal(prior, after) {
		t.Fatal("rejected rename changed saved metadata", err)
	}
}

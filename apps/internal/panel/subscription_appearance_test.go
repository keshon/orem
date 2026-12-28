package panel

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/profiles"
)

func TestSubscriptionAppearanceSaveExportResetAndStableIdentity(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, ".state")
	err := os.Mkdir(state, 0700)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".env":               "NAIVE_DOMAIN=proxy.example.com\n",
		".state/users":       "alice:u1111111111111111:" + strings.Repeat("a", 64) + ":enabled:2026-01-01:" + strings.Repeat("b", 64) + "\n",
		".state/routes.conf": "# node-id exit:local FIN\n# node-id relay:192.0.2.10 HCH\npilot 192.0.2.10:31000\n",
	}
	for name, content := range files {
		err = os.WriteFile(filepath.Join(root, name), []byte(content), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	app := &panel{root: root}
	read := httptest.NewRecorder()
	app.subscriptionAppearance(read, httptest.NewRequest("GET", "/setup/subscription-appearance", nil))
	var response struct {
		Settings profiles.Appearance
		Examples []profiles.NameExample
	}
	err = json.Unmarshal(read.Body.Bytes(), &response)
	if err != nil || response.Settings.Title != "OREM" || response.Settings.Format != profiles.DefaultFormat || response.Settings.Separator == nil || *response.Settings.Separator != "-" || len(response.Examples) != 2 {
		t.Fatalf("defaults and current route preview: %s %v", read.Body, err)
	}
	save := func(body string, status int, field string) {
		t.Helper()
		w := httptest.NewRecorder()
		app.subscriptionAppearance(w, httptest.NewRequest("POST", "/setup/subscription-appearance", strings.NewReader(body)))
		if w.Code != status || w.Header().Get("X-OREM-Field") != field {
			t.Fatalf("save %d %s", w.Code, w.Body)
		}
	}
	feed := func() (string, string) {
		t.Helper()
		r := httptest.NewRequest("GET", "/subscriptions/"+strings.Repeat("b", 64), nil)
		r.SetPathValue("token", strings.Repeat("b", 64))
		w := httptest.NewRecorder()
		app.subscriptionFeed(w, r, make(chan struct{}, 1))
		if w.Code != 200 {
			t.Fatalf("feed %d %s", w.Code, w.Body)
		}
		body, err := base64.StdEncoding.DecodeString(w.Body.String())
		if err != nil {
			t.Fatal(err)
		}
		return string(body), w.Header().Get("Profile-Title")
	}
	before, _ := feed()
	defaultShared, err := app.userProfiles("alice", "pilot")
	if err != nil {
		t.Fatal(err)
	}
	if defaultShared[0].Link != strings.Fields(before)[1] {
		t.Fatal("default subscription and shared profile names differ")
	}
	if runtime.GOOS == "linux" {
		defaultCLI, err := controller.User(root, "link", "alice", []string{"pilot"})
		if err != nil || strings.TrimSpace(defaultCLI) != defaultShared[0].Link {
			t.Fatal("default CLI and shared profile names differ", err)
		}
	}
	save(`{"title":"Домашние маршруты","format":"{path} · {protocol}","separator":" → ","reverse":true}`, 204, "")
	after, title := feed()
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(title, "base64:"))
	if err != nil || string(decoded) != "Домашние маршруты" {
		t.Fatal("Unicode subscription title not encoded", title)
	}
	beforeLinks := strings.Fields(before)
	afterLinks := strings.Fields(after)
	if len(beforeLinks) != len(afterLinks) {
		t.Fatal("profile count changed")
	}
	for i, link := range afterLinks {
		old, _, _ := strings.Cut(beforeLinks[i], "#")
		base, _, _ := strings.Cut(link, "#")
		if base != old {
			t.Fatal("connection parameters changed")
		}
		parsed, err := url.Parse(link)
		if err != nil || !strings.HasPrefix(parsed.Fragment, "FIN") {
			t.Fatal("custom profile name missing", link)
		}
		if i == 1 && !strings.Contains(parsed.Fragment, "FIN → HCH") {
			t.Fatal("saved order and separator did not reach subscription", link)
		}
	}
	shared, err := app.userProfiles("alice", "pilot")
	if err != nil || shared[0].Link != afterLinks[1] {
		t.Fatal("QR profile and subscription names differ", err)
	}
	if runtime.GOOS == "linux" {
		customCLI, err := controller.User(root, "link", "alice", []string{"pilot"})
		if err != nil || strings.TrimSpace(customCLI) != shared[0].Link {
			t.Fatal("custom CLI and shared profile names differ", err)
		}
	}
	settingsFile := filepath.Join(state, profiles.AppearanceFile)
	stored, err := os.ReadFile(settingsFile)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := profiles.ReadAppearance(root)
	if err != nil || !saved.Reverse {
		t.Fatal("path order was not persisted", err)
	}
	save(`{"title":"OREM","format":"{missing}"}`, 400, "format")
	save(`{"title":"OREM","format":"{exit}"}`, 400, "format")
	save(`{"title":"OREM","format":"{path}","separator":"\n"}`, 400, "separator")
	save(`{"title":"bad\r\nheader","format":"{path}"}`, 400, "title")
	save(`{"title":"OREM","format":"{path}","unknown":true}`, 400, "")
	unchanged, err := os.ReadFile(settingsFile)
	if err != nil || !bytes.Equal(stored, unchanged) {
		t.Fatal("invalid input replaced settings")
	}
	info, err := os.Stat(settingsFile)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal("settings permissions", err)
	}
	save(`{"title":"OREM","format":"{protocol}--{path}"}`, 204, "")
	reset, title := feed()
	if reset != before || title != "OREM" {
		t.Fatal("reset did not restore default feed")
	}
	for name, content := range files {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || string(raw) != content {
			t.Fatal("appearance changed persistent identity", name, err)
		}
	}
	for _, method := range []string{"GET", "POST"} {
		r := httptest.NewRequest(method, "http://localhost/setup/subscription-appearance", strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		app.handler("localhost", "").ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("appearance API is not session protected", w.Code)
		}
	}
}

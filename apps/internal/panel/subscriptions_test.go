package panel

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestViewSubscriptionPreservesRevocation(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, ".state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("NAIVE_DOMAIN=proxy.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("b", 64)
	registry := "active:u1111111111111111:" + strings.Repeat("a", 64) + ":enabled:2026-01-01:" + token + "\n" +
		"revoked:u2222222222222222:" + strings.Repeat("c", 64) + ":enabled:2026-01-01:\n" +
		"disabled:u3333333333333333:" + strings.Repeat("d", 64) + ":disabled:2026-01-01:" + strings.Repeat("e", 64) + "\n"
	path := filepath.Join(state, "users")
	if err := os.WriteFile(path, []byte(registry), 0600); err != nil {
		t.Fatal(err)
	}

	app := &panel{root: root}
	for _, test := range []struct {
		name string
		link string
		code int
	}{
		{"active", "https://proxy.example.com/subscriptions/" + token, http.StatusOK},
		{"revoked", "", http.StatusOK},
		{"disabled", "", http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/users/"+test.name+"/subscription/view", nil)
			request.SetPathValue("name", test.name)
			request.SetPathValue("action", "view")
			response := httptest.NewRecorder()
			app.subscription(response, request)
			if response.Code != test.code {
				t.Fatalf("status = %d, want %d", response.Code, test.code)
			}
			if test.code == http.StatusOK {
				var result map[string]string
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result["link"] != test.link {
					t.Fatal("unexpected subscription view")
				}
			}
		})
	}

	after, err := os.ReadFile(path)
	if err != nil || string(after) != registry {
		t.Fatal("reading subscription changed the registry")
	}
}

func TestSubscriptionProtocolFilter(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(filepath.Join(root, ".state"), 0700)
	os.WriteFile(filepath.Join(root, ".env"), []byte("NAIVE_DOMAIN=proxy.example.com\n"), 0600)
	token := strings.Repeat("b", 64)
	registry := "alice:u1111111111111111:" + strings.Repeat("a", 64) + ":enabled:2026-01-01:" + token + "\n"
	path := filepath.Join(root, ".state", "users")
	os.WriteFile(path, []byte(registry), 0600)
	app := &panel{root: root}
	feed := func() string {
		r := httptest.NewRequest("GET", "/subscriptions/"+token, nil)
		r.SetPathValue("token", token)
		w := httptest.NewRecorder()
		app.subscriptionFeed(w, r, make(chan struct{}, 1))
		if w.Code != 200 {
			t.Fatalf("feed %d %s", w.Code, w.Body)
		}
		raw, err := base64.StdEncoding.DecodeString(w.Body.String())
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if !strings.Contains(feed(), "naive+https://") {
		t.Fatal("default feed missing Naive")
	}
	save := func(body string) int {
		r := httptest.NewRequest("POST", "/users/alice/subscription-protocol", strings.NewReader(body))
		r.SetPathValue("name", "alice")
		w := httptest.NewRecorder()
		app.subscriptionProtocol(w, r)
		return w.Code
	}
	const hideNaive = `{"protocol":"naive+https","enabled":false}`
	if save(hideNaive) != 409 || !strings.Contains(feed(), "naive+https://") {
		t.Fatal("removed last profile")
	}
	if err := os.WriteFile(filepath.Join(root, "routes.conf"), []byte("# master-exit master proxy.example.com\n# protocols direct 31000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		body := fmt.Sprintf(`{"protocol":"naive+https","enabled":%t}`, enabled)
		if code := save(body); code != 200 {
			t.Fatalf("save %d", code)
		}
		if !enabled && (save(`{"protocol":"hysteria2","enabled":false}`) != 409 || !strings.Contains(feed(), "hysteria2://")) {
			t.Fatal("removed last Hysteria profile")
		}
		if strings.Contains(feed(), "naive+https://") != enabled {
			t.Fatal("filter not applied")
		}
		raw, _ := os.ReadFile(path)
		if string(raw) != registry {
			t.Fatal("filter changed account credentials")
		}
	}
}

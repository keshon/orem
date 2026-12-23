package panel

import (
	"encoding/json"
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

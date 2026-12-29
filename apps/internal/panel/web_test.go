package panel

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedWebRoutes(t *testing.T) {
	app := &panel{}
	handler := app.handler("127.0.0.1:8090", "")
	index, err := assets.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"/", "/fonts.css", "/interaction.css"}
	for _, m := range regexp.MustCompile(`(?:src|href)="\./([^"?]+)`).FindAllSubmatch(index, -1) {
		paths = append(paths, "/"+string(m[1]))
	}
	for _, path := range paths {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090"+path, nil)
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.Len() == 0 {
			t.Errorf("%s: response %d", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/unknown", nil))
	if response.Code != http.StatusNotFound || response.Body.Len() == 0 {
		t.Fatal("embedded 404 unavailable")
	}
}

func TestFontPolicyKeepsScriptsAndConnectionsLocal(t *testing.T) {
	app := &panel{}
	response := httptest.NewRecorder()
	app.handler("localhost", "").ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://localhost/fonts.css", nil))
	policy := make(map[string]string)
	for _, directive := range strings.Split(response.Header().Get("Content-Security-Policy"), "; ") {
		name, value, _ := strings.Cut(directive, " ")
		policy[name] = value
	}
	for name, want := range map[string]string{
		"default-src": "'none'",
		"style-src":   "'self' https://fonts.googleapis.com",
		"font-src":    "'self' https://fonts.gstatic.com",
		"script-src":  "'self'",
		"connect-src": "'self'",
	} {
		if policy[name] != want {
			t.Errorf("%s = %q, want %q", name, policy[name], want)
		}
	}
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "family=Noto+Color+Emoji") {
		t.Fatal("shared Google Fonts stylesheet is not served")
	}
}

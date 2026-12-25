package panel

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEmbeddedWebRoutes(t *testing.T) {
	app := &panel{}
	handler := app.handler("127.0.0.1:8090", "")
	for _, path := range []string{"/", "/orem.svg", "/panel.css", "/dialogs.css", "/interaction.css", "/topology.css", "/panel.js", "/grouped-dropdown.css", "/grouped-dropdown.js", "/qrcode.js", "/relay-command.js", "/topology.js", "/topology-camera.js"} {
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

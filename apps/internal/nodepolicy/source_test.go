package nodepolicy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestSourceReportsHostPortsOnAuthenticatedPolicyRequest(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "ports", true: "unavailable"}[fail], func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				want := "30000,30500"
				if fail {
					want = "unavailable"
				}
				if r.Header.Get("Authorization") != "Bearer test" || r.Header.Get("X-OREM-Occupied-Ports") != want {
					t.Error("missing authenticated occupied-port report")
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer server.Close()
			endpoint, _ := url.Parse(server.URL)
			source := Source{URL: endpoint, Token: "test", Unified: true, Dir: t.TempDir(), OccupiedPorts: func() (string, error) {
				if fail {
					return "", errors.New("socket tables unreadable")
				}
				return "30000,30500", nil
			}}
			_, _ = source.Fetch(t.Context(), server.Client(), 0)
		})
	}
}

func TestStreamCapabilityWaitsForReleaseReadiness(t *testing.T) {
	for _, ready := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Header.Get("X-OREM-Streams") == "1") != ready || (r.Header.Get("X-OREM-TCP-Peers") == "1") != ready {
				t.Error("premature stream capability")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		endpoint, err := url.Parse(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		source := Source{URL: endpoint, Token: "test", Unified: true, Dir: t.TempDir(), MTLSCapabilityReady: func() bool { return ready }}
		source.Fetch(t.Context(), server.Client(), 0)
		server.Close()
	}
}

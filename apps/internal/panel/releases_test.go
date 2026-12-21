package panel

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type registryTransport func(*http.Request) (*http.Response, error)

func (f registryTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPublishedReleasesAndDigest(t *testing.T) {
	first := strings.Repeat("a", 40)
	second := strings.Repeat("b", 40)
	digest := "sha256:" + strings.Repeat("c", 64)
	client := &http.Client{Transport: registryTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "ghcr.io" {
			t.Fatalf("unexpected registry %s", r.URL.Host)
		}
		response := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}
		var body string
		switch r.URL.Path {
		case "/token":
			if r.URL.Query().Get("scope") != "repository:"+"keshon/orem-node"+":pull" {
				t.Fatal("wrong token scope")
			}
			body = `{"token":"test-token"}`
		case "/v2/" + "keshon/orem-node" + "/tags/list":
			if r.Header.Get("Authorization") != "Bearer test-token" {
				response.StatusCode = 401
				response.Header.Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token",service="ghcr.io"`)
				return response, nil
			}
			if r.URL.Query().Get("last") == "" {
				body = `{"tags":["` + first + `","latest"]}`
				response.Header.Set("Link", `</v2/`+"keshon/orem-node"+`/tags/list?n=100&last=`+first+`>; rel="next"`)
			} else {
				body = `{"tags":["` + first + `","` + second + `"]}`
			}
		case "/v2/" + "keshon/orem-node" + "/manifests/" + second:
			if r.Header.Get("Authorization") != "Bearer test-token" {
				response.StatusCode = 401
				response.Header.Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token",service="ghcr.io"`)
				return response, nil
			}
			if r.Method != http.MethodHead {
				t.Fatal("manifest lookup not pinned")
			}
			response.Header.Set("Docker-Content-Digest", digest)
			body = ""
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		response.Body = io.NopCloser(strings.NewReader(body))
		return response, nil
	})}
	releases, err := publishedVersions(context.Background(), client, "")
	if err != nil || len(releases) != 2 || releases[0] != second || releases[1] != first {
		t.Fatalf("unexpected releases %v %v", releases, err)
	}
	got, err := publishedDigest(context.Background(), client, "", second)
	if err != nil || got != digest {
		t.Fatalf("unexpected digest %s %v", got, err)
	}
	if _, err = publishedDigest(context.Background(), client, "", "latest"); err == nil {
		t.Fatal("non-commit tag accepted")
	}
}

func TestReleasePaginationRejectsForeignRegistry(t *testing.T) {
	client := &http.Client{Transport: registryTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "ghcr.io" {
			t.Fatal("sent registry request to another host")
		}
		h := make(http.Header)
		body := `{"token":"test-token"}`
		if r.URL.Path != "/token" {
			h.Set("Link", `<https://example.test/tags>; rel="next"`)
			body = `{"tags":[]}`
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	if _, err := publishedVersions(context.Background(), client, ""); err == nil {
		t.Fatal("foreign pagination link accepted")
	}
}

func TestDockerHubBearerChallenge(t *testing.T) {
	version := strings.Repeat("d", 40)
	digest := "sha256:" + strings.Repeat("e", 64)
	t.Setenv("OREM_REGISTRY_USERNAME", "")
	t.Setenv("OREM_REGISTRY_PASSWORD", "")
	t.Setenv("OREM_REGISTRY_TOKEN_HOST", "")
	client := &http.Client{Transport: registryTransport(func(r *http.Request) (*http.Response, error) {
		h := make(http.Header)
		code := 200
		body := "{}"
		switch r.URL.Host {
		case "registry-1.docker.io":
			if r.URL.Path != "/v2/example/orem-node/manifests/"+version {
				t.Fatal(r.URL.Path)
			}
			if r.Header.Get("Authorization") == "" {
				code = 401
				h.Set("WWW-Authenticate", `Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:example/orem-node:pull"`)
			} else {
				h.Set("Docker-Content-Digest", digest)
			}
		case "auth.docker.io":
			if r.URL.Query().Get("scope") != "repository:example/orem-node:pull" {
				t.Fatal("wrong scope")
			}
			body = `{"access_token":"test"}`
		default:
			t.Fatalf("unexpected host: %s", r.URL.Host)
		}
		return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	got, err := publishedDigest(context.Background(), client, "docker.io/example/orem-node", version)
	if err != nil || got != digest {
		t.Fatalf("digest %s: %v", got, err)
	}
}

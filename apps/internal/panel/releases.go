package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

const registryHost = "https://ghcr.io"
const nodeRepository = "keshon/orem-node"
const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

func releaseClient() *http.Client {
	return &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func registryRequest(ctx context.Context, client *http.Client, method, endpoint, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", manifestTypes)
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, errors.New("registry request failed")
	}
	return response, nil
}

func registryToken(ctx context.Context, client *http.Client) (string, error) {
	query := url.Values{"service": {"ghcr.io"}, "scope": {"repository:" + nodeRepository + ":pull"}}
	response, err := registryRequest(ctx, client, http.MethodGet, registryHost+"/token?"+query.Encode(), "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var result struct {
		Token string `json:"token"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result)
	if err != nil || result.Token == "" {
		return "", errors.New("registry token unavailable")
	}
	return result.Token, nil
}

func publishedVersions(ctx context.Context, client *http.Client) ([]string, error) {
	token, err := registryToken(ctx, client)
	if err != nil {
		return nil, err
	}
	endpoint := registryHost + "/v2/" + nodeRepository + "/tags/list?n=100"
	versions := []string{}
	seen := map[string]bool{}
	for page := 0; page < 20; page++ {
		response, err := registryRequest(ctx, client, http.MethodGet, endpoint, token)
		if err != nil {
			return nil, err
		}
		var result struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
		response.Body.Close()
		if err != nil {
			return nil, err
		}
		for _, tag := range result.Tags {
			if nodepolicy.ValidVersion(tag) && !seen[tag] {
				versions = append(versions, tag)
				seen[tag] = true
			}
		}
		link := response.Header.Get("Link")
		if link == "" {
			slices.Reverse(versions)
			return versions, nil
		}
		target, _, ok := strings.Cut(strings.TrimPrefix(link, "<"), ">")
		if !strings.HasPrefix(link, "<") || !ok {
			return nil, errors.New("invalid registry pagination")
		}
		parsed, err := url.Parse(target)
		if err != nil {
			return nil, err
		}
		base, _ := url.Parse(endpoint)
		next := base.ResolveReference(parsed)
		if next.Scheme != "https" || next.Host != "ghcr.io" || next.User != nil || next.Path != "/v2/"+nodeRepository+"/tags/list" || next.String() == endpoint {
			return nil, errors.New("invalid registry pagination")
		}
		endpoint = next.String()
	}
	return nil, errors.New("registry version listing exceeds page limit")
}

func publishedDigest(ctx context.Context, client *http.Client, version string) (string, error) {
	if !nodepolicy.ValidVersion(version) {
		return "", errors.New("invalid release version")
	}
	token, err := registryToken(ctx, client)
	if err != nil {
		return "", err
	}
	response, err := registryRequest(ctx, client, http.MethodHead, registryHost+"/v2/"+nodeRepository+"/manifests/"+version, token)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	digest := response.Header.Get("Docker-Content-Digest")
	if !nodepolicy.ValidDigest(digest) {
		return "", errors.New("invalid registry digest")
	}
	return digest, nil
}

func listPublishedVersions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	versions, err := publishedVersions(ctx, releaseClient())
	if err != nil {
		http.Error(w, "Could not load GHCR releases.", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, versions)
}

func getPublishedDigest(w http.ResponseWriter, r *http.Request) {
	version := r.PathValue("version")
	if !nodepolicy.ValidVersion(version) {
		http.Error(w, "Invalid release version.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	digest, err := publishedDigest(ctx, releaseClient(), version)
	if err != nil {
		http.Error(w, "Could not resolve GHCR release.", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Digest string `json:"digest"`
	}{Digest: digest})
}

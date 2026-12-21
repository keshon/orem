package panel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

const manifestTypes = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

var challengeField = regexp.MustCompile(`([a-zA-Z]+)="([^"\r\n]*)"`)

type registry struct {
	host, repository, username, password, tokenHost, token string
	client                                                 *http.Client
}

func releaseClient() *http.Client {
	return &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func newRegistry(client *http.Client, repository string) (registry, error) {
	repository = nodepolicy.NodeRepository(repository)
	if !nodepolicy.ValidRepository(repository) {
		return registry{}, errors.New("invalid registry repository")
	}
	host, path, _ := strings.Cut(repository, "/")
	tokenHost := host
	if host == "docker.io" {
		host = "registry-1.docker.io"
		tokenHost = "auth.docker.io"
	}
	if configured := os.Getenv("OREM_REGISTRY_TOKEN_HOST"); configured != "" {
		tokenHost = configured
	}
	return registry{host: host, repository: path, username: os.Getenv("OREM_REGISTRY_USERNAME"), password: os.Getenv("OREM_REGISTRY_PASSWORD"), tokenHost: tokenHost, client: client}, nil
}

func (r registry) endpoint(suffix string) string {
	return "https://" + r.host + "/v2/" + r.repository + suffix
}

func (r *registry) request(ctx context.Context, method, endpoint string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", manifestTypes)
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	} else if r.username != "" {
		req.SetBasicAuth(r.username, r.password)
	}
	return r.client.Do(req)
}

func (r *registry) get(ctx context.Context, method, endpoint string) (*http.Response, error) {
	response, err := r.request(ctx, method, endpoint)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusUnauthorized {
		challenge := response.Header.Get("WWW-Authenticate")
		response.Body.Close()
		err = r.authorize(ctx, challenge)
		if err != nil {
			return nil, err
		}
		response, err = r.request(ctx, method, endpoint)
		if err != nil {
			return nil, err
		}
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, errors.New("registry request failed")
	}
	return response, nil
}

func (r *registry) authorize(ctx context.Context, challenge string) error {
	scheme, fields, _ := strings.Cut(challenge, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return errors.New("registry authentication unavailable")
	}
	values := map[string]string{}
	for _, match := range challengeField.FindAllStringSubmatch(fields, -1) {
		values[strings.ToLower(match[1])] = match[2]
	}
	realm, err := url.Parse(values["realm"])
	if err != nil || realm.Scheme != "https" || realm.User != nil || realm.Host != r.tokenHost || realm.Fragment != "" {
		return errors.New("untrusted registry token service")
	}
	query := realm.Query()
	query.Set("scope", "repository:"+r.repository+":pull")
	if values["service"] != "" {
		query.Set("service", values["service"])
	}
	realm.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	if r.username != "" {
		req.SetBasicAuth(r.username, r.password)
	}
	response, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("registry token request failed")
	}
	var result struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result)
	if result.Token == "" {
		result.Token = result.AccessToken
	}
	if err != nil || result.Token == "" {
		return errors.New("registry token unavailable")
	}
	r.token = result.Token
	return nil
}

func publishedVersions(ctx context.Context, client *http.Client, repository string) ([]string, error) {
	r, err := newRegistry(client, repository)
	if err != nil {
		return nil, err
	}
	endpoint := r.endpoint("/tags/list?n=100")
	versions := []string{}
	seen := map[string]bool{}
	for page := 0; page < 20; page++ {
		response, err := r.get(ctx, http.MethodGet, endpoint)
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
		if next.Scheme != "https" || next.Host != r.host || next.User != nil || next.Path != "/v2/"+r.repository+"/tags/list" || next.String() == endpoint {
			return nil, errors.New("invalid registry pagination")
		}
		endpoint = next.String()
	}
	return nil, errors.New("registry version listing exceeds page limit")
}

func publishedDigest(ctx context.Context, client *http.Client, repository, version string) (string, error) {
	if !nodepolicy.ValidVersion(version) {
		return "", errors.New("invalid release version")
	}
	r, err := newRegistry(client, repository)
	if err != nil {
		return "", err
	}
	response, err := r.get(ctx, http.MethodHead, r.endpoint("/manifests/"+version))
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

func (p *exitPolicies) listPublishedVersions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	versions, err := publishedVersions(ctx, releaseClient(), p.releaseRepository)
	if err != nil {
		http.Error(w, "Could not load registry releases.", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, versions)
}
func (p *exitPolicies) getPublishedDigest(w http.ResponseWriter, r *http.Request) {
	version := r.PathValue("version")
	if !nodepolicy.ValidVersion(version) {
		http.Error(w, "Invalid release version.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	digest, err := publishedDigest(ctx, releaseClient(), p.releaseRepository, version)
	if err != nil {
		http.Error(w, "Could not resolve registry release.", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Digest string `json:"digest"`
	}{Digest: digest})
}

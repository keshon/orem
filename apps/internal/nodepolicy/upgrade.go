package nodepolicy

import (
	"net/url"
	"regexp"
	"strings"
)

const DefaultNodeImage = "ghcr.io/keshon/orem-node"

var repositoryPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)

func ValidRepository(repository string) bool {
	if !repositoryPattern.MatchString(repository) || len(repository) > 255 {
		return false
	}
	host, _, _ := strings.Cut(repository, "/")
	if !strings.ContainsAny(host, ".:") && host != "localhost" {
		return false
	}
	u, err := url.Parse("https://" + repository)
	return err == nil && u.Hostname() != ""
}
func NodeRepository(repository string) string {
	if repository == "" {
		return DefaultNodeImage
	}
	return repository
}

var versionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var operationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func ValidVersion(version string) bool { return versionPattern.MatchString(version) }
func ValidDigest(digest string) bool   { return digestPattern.MatchString(digest) }

type Upgrade struct {
	ID         string `json:"id"`
	Version    string `json:"version"`
	Digest     string `json:"digest"`
	Repository string `json:"repository,omitempty"`
}

func (u Upgrade) Valid() bool {
	return operationPattern.MatchString(u.ID) && ValidVersion(u.Version) && ValidDigest(u.Digest) && (u.Repository == "" || ValidRepository(u.Repository))
}

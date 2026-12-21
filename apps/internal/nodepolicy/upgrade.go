package nodepolicy

import "regexp"

const NodeImage = "ghcr.io/keshon/orem-node"

var versionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var operationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func ValidVersion(version string) bool { return versionPattern.MatchString(version) }
func ValidDigest(digest string) bool   { return digestPattern.MatchString(digest) }

type Upgrade struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

func (u Upgrade) Valid() bool {
	return operationPattern.MatchString(u.ID) && ValidVersion(u.Version) && ValidDigest(u.Digest)
}

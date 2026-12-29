package panel

import (
	"context"
	"net/http"
	"time"

	"github.com/keshon/orem/apps/internal/imageregistry"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func (p *policyService) listPublishedVersions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	versions, err := imageregistry.Versions(ctx, imageregistry.HTTPClient(), p.releaseRepository)
	if err != nil {
		http.Error(w, "Could not load registry releases.", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, versions)
}
func (p *policyService) getPublishedDigest(w http.ResponseWriter, r *http.Request) {
	version := r.PathValue("version")
	if !nodepolicy.ValidVersion(version) {
		http.Error(w, "Invalid release version.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	digest, err := imageregistry.Digest(ctx, imageregistry.HTTPClient(), p.releaseRepository, version)
	if err != nil {
		http.Error(w, "Could not resolve registry release.", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Digest string `json:"digest"`
	}{Digest: digest})
}

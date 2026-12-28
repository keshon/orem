package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func (p *panel) subscriptionAppearance(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var appearance profiles.Appearance
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		err := decoder.Decode(&appearance)
		if err != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "Provide a subscription title and name format.", http.StatusBadRequest)
			return
		}
		field := appearance.InvalidField()
		if field != "" {
			w.Header().Set("X-OREM-Field", field)
			message := "Use 1–64 characters without control characters."
			if field == "format" {
				message = "Use 1–128 characters and only {protocol} and {path}."
			}
			if field == "separator" {
				message = "Use up to 16 characters without control characters. Spaces or an empty separator are allowed."
			}
			http.Error(w, message, http.StatusBadRequest)
			return
		}
		raw, err := json.Marshal(appearance)
		if err == nil {
			err = nodepolicy.WritePrivate(filepath.Join(p.root, ".state", profiles.AppearanceFile), raw)
		}
		if err != nil {
			writeError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	appearance, err := profiles.ReadAppearance(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	catalog, err := stackstate.ReadCatalog(p.root)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Settings profiles.Appearance    `json:"settings"`
		Examples []profiles.NameExample `json:"examples"`
	}{Settings: appearance.Effective(), Examples: profiles.NameExamples(catalog)})
}

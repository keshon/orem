package routing

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func LoadPaths(dir string) (map[string]HysteriaPath, error) {
	paths := make(map[string]HysteriaPath)
	raw, err := os.ReadFile(filepath.Join(dir, "protocol-paths.json"))
	if errors.Is(err, os.ErrNotExist) {
		return paths, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &paths)
	if paths == nil {
		paths = make(map[string]HysteriaPath)
	}
	if err != nil {
		return nil, err
	}
	for route, path := range paths {
		// Old reservations contain two TCP forwards alongside each UDP hop.
		for id, plans := range path.Forwards {
			path.Forwards[id] = slices.DeleteFunc(plans, func(plan nodepolicy.Forward) bool { return !plan.UDP })
		}
		path.Engine.RealityPort, path.Engine.TrojanPort = 0, 0
		paths[route] = path
	}
	return paths, nil
}

func SavePaths(dir string, paths map[string]HysteriaPath) error {
	raw, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(filepath.Join(dir, "protocol-paths.json"), raw)
}

// reserveProtocols owns private engine ports and public relay listeners for this path.
// A retry reuses the saved UDP port on each hop.
func EffectivePolicy(paths map[string]HysteriaPath, id string, disabled stackstate.DisabledProtocols) ([]nodepolicy.Forward, []nodepolicy.Engine) {
	var ids []string
	for route := range paths {
		ids = append(ids, route)
	}
	slices.Sort(ids)
	var forwards []nodepolicy.Forward
	var engines []nodepolicy.Engine
	for _, route := range ids {
		path := paths[route]
		forwards = append(forwards, path.ActiveForwards(id, disabled)...)
		if path.Exit == id {
			engine := path.ActiveEngine(disabled)
			if engine.Enabled() {
				engines = append(engines, engine)
			}
		}
	}
	return forwards, engines
}

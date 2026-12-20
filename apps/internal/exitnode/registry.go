package exitnode

import (
	"context"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// registryRuntime installs access rules for the existing Caddy authorizer.
type registryRuntime struct {
	source nodepolicy.Source
}

func (r registryRuntime) Restore(context.Context) (uint64, error) {
	snapshot, err := nodepolicy.Restore(r.source.Dir, r.source.Node, r.source.Key)
	return snapshot.Version, err
}

func (r registryRuntime) Apply(_ context.Context, candidate nodepolicy.Candidate, _ uint64) error {
	_, err := r.source.Install(candidate)
	return err
}

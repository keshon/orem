package panel

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/keshon/orem/apps/internal/health"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func (p *panel) verifyProtocolTraffic(ctx context.Context, host string, entry netip.Addr, profiles stackstate.ProtocolProfiles, route string, probe routeProbe) error {
	disabled, err := stackstate.ReadProtocolSwitches(filepath.Join(p.root, ".state", "routes.conf"))
	if err != nil {
		return err
	}
	account := stackstate.Account{Login: probe.login, Password: probe.password, Routes: route, Status: "enabled"}
	if protocol := stackstate.Hysteria2; disabled.Enabled(protocol) {
		credential, err := account.CredentialFor(stackstate.Route{ID: route}, protocol)
		if err != nil {
			return err
		}
		err = health.VerifyProtocol(ctx, p.enrollment.probeCA, host, entry, profiles, protocol, credential.Secret)
		if err != nil {
			return fmt.Errorf("%s public entry verification failed: %w", protocol, err)
		}
	}
	return nil
}

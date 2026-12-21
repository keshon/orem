package engines

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func TestXrayBlocksPrivateDestinations(t *testing.T) {
	config := xrayConfig(netip.IPv4Unspecified(), nodepolicy.Engine{}, "127.0.0.1:10000", "exit.test", "127.0.0.1:9445", "127.0.0.1:9446", "cert.pem", "key.pem")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Settings struct {
				FinalRules []struct {
					Action string   `json:"action"`
					IP     []string `json:"ip"`
				} `json:"finalRules"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	err = json.Unmarshal(raw, &decoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Outbounds) != 1 || decoded.Outbounds[0].Protocol != "freedom" {
		t.Fatal("expected the direct freedom outbound")
	}
	rules := decoded.Outbounds[0].Settings.FinalRules
	if len(rules) != 1 || rules[0].Action != "block" {
		t.Fatal("expected a blocking final rule")
	}
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"224.0.0.0/4", "240.0.0.0/4", "::/96", "fc00::/7",
		"fe80::/10", "ff00::/8",
	} {
		if !slices.Contains(rules[0].IP, cidr) {
			t.Errorf("missing blocked destination range %s", cidr)
		}
	}
}

func TestProtocolFallbacksUseLocalWebsite(t *testing.T) {
	address := netip.MustParseAddr("192.0.2.1")
	plan := nodepolicy.Engine{RealityPort: 30000, TrojanPort: 30001, HysteriaPort: 30000}
	const tlsFallback = "127.0.0.1:9445"
	const webFallback = "127.0.0.1:9446"
	xray := xrayConfig(address, plan, "127.0.0.1:10000", "exit.test", tlsFallback, webFallback, "cert.pem", "key.pem")
	reality, trojan := xray.Inbounds[0], xray.Inbounds[1]
	if reality.Stream.Reality.Target != tlsFallback || len(reality.Settings.Fallbacks) != 0 {
		t.Fatal("REALITY must forward TLS to the private HTTPS handler")
	}
	if len(trojan.Settings.Fallbacks) != 1 || trojan.Settings.Fallbacks[0].Dest != webFallback {
		t.Fatal("Trojan must forward decrypted HTTP to the private HTTP handler")
	}
	if !slices.Equal(trojan.Stream.TLS.ALPN, []string{"h2", "http/1.1"}) {
		t.Fatal("Trojan must negotiate the HTTP protocols supported by the fallback")
	}
	hysteria := hysteriaConfig(address, plan.HysteriaPort, "cert.pem", "key.pem", "http://127.0.0.1:10001/auth", "127.0.0.1:10002", "secret", webFallback)
	if hysteria.Masquerade.Type != "proxy" || hysteria.Masquerade.Proxy.URL != "http://"+webFallback || !hysteria.Masquerade.Proxy.RewriteHost {
		t.Fatal("Hysteria masquerade must use the private HTTP handler")
	}
}

func TestXrayOmitsDisabledInbounds(t *testing.T) {
	for _, plan := range []nodepolicy.Engine{
		{RealityPort: 30000}, {TrojanPort: 30001}, {HysteriaPort: 30000},
	} {
		config := xrayConfig(netip.IPv4Unspecified(), plan, "127.0.0.1:10000", "exit.test", "127.0.0.1:9445", "127.0.0.1:9446", "cert.pem", "key.pem")
		for _, inbound := range config.Inbounds {
			if inbound.Port == 0 || inbound.Protocol == "vless" && plan.RealityPort == 0 || inbound.Protocol == "trojan" && plan.TrojanPort == 0 {
				t.Fatal("disabled Xray inbound remains configured")
			}
		}
		if (len(config.Inbounds) == 0) != (plan.HysteriaPort != 0) {
			t.Fatal("unexpected Xray listener count")
		}
	}
	full := nodepolicy.Engine{Route: "test", RealityPort: 30000, TrojanPort: 30001, HysteriaPort: 30000}
	partial := full
	partial.TrojanPort = 0
	if !sameEngineReservation(full, partial) || !sameEngineReservation(partial, full) {
		t.Fatal("engine switch cannot reuse the reservation")
	}
}

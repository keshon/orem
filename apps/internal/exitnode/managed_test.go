package exitnode

import (
	"encoding/json"
	"github.com/keshon/orem/apps/internal/exitnode/naive"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/registration"
)

func TestManagedExitACMEConfig(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join("..", "..", "..", "deploy", "exit")
	assets := map[string]string{"connect.caddy": filepath.Join(root, "caddy", "connect.caddy"), "egress.json": filepath.Join(root, "managed", "egress.json")}
	for name, source := range assets {
		raw, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(filepath.Join(dir, name), raw, 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	runtime := &Managed{registration: registration.Config{ExitHost: "exit.example.com"}, assets: dir}
	err := naive.WriteConfigs(dir, runtime.assets, runtime.registration, runtime.entry)
	if err != nil {
		t.Fatal(err)
	}
	caddy, err := os.ReadFile(filepath.Join(dir, "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(caddy), ":443, exit.example.com") || !strings.Contains(string(caddy), "https://exit.example.com:9444") {
		t.Fatal("exit must manage the same public hostname on both TLS listeners")
	}
	if strings.Contains(string(caddy), ":9445") || !strings.Contains(string(caddy), "respond @connect 405") {
		t.Fatal("Hysteria fallback must reject proxy CONNECT")
	}
	if !strings.Contains(string(caddy), "http://:9446 {\n bind 127.0.0.1\n import cover_web") ||
		!strings.Contains(string(caddy), "servers 127.0.0.1:9446 {\n  protocols h1 h2c") {
		t.Fatal("Hysteria must use a private HTTP fallback")
	}
	if !strings.Contains(string(caddy), "respond @control 404") || strings.Count(string(caddy), "import cover_web") != 1 {
		t.Fatal("the fallback listener must reject private control routes")
	}
	egress, err := os.ReadFile(filepath.Join(dir, "egress.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(egress), `"listen": "127.0.0.1"`) || !strings.Contains(string(egress), `"0.0.0.0/8"`) {
		t.Fatal("UoT must bind loopback and retain destination ACLs")
	}

	binary := os.Getenv("OREM_TEST_CADDY")
	validate := func(t *testing.T) {
		t.Helper()
		if binary == "" {
			return
		}
		cmd := exec.Command(binary, "validate", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Caddy validation: %v\n%s", err, output)
		}
		if runtime.entry.Bridge == "" || runtime.registration.TLSDir != "" {
			return
		}
		cmd = exec.Command(binary, "adapt", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile")
		cmd.Dir = dir
		output, err = cmd.Output()
		if err != nil {
			t.Fatalf("Caddy adaptation: %v", err)
		}
		var adapted struct {
			Apps struct {
				TLS struct {
					Automation struct {
						Policies []struct {
							Issuers []struct {
								Module     string `json:"module"`
								Challenges struct {
									HTTP struct {
										Disabled bool `json:"disabled"`
									} `json:"http"`
									TLSALPN struct {
										Disabled      bool `json:"disabled"`
										AlternatePort int  `json:"alternate_port"`
									} `json:"tls-alpn"`
								} `json:"challenges"`
							} `json:"issuers"`
						} `json:"policies"`
					} `json:"automation"`
				} `json:"tls"`
			} `json:"apps"`
		}
		err = json.Unmarshal(output, &adapted)
		if err != nil {
			t.Fatal(err)
		}
		issuers := 0
		for _, policy := range adapted.Apps.TLS.Automation.Policies {
			for _, issuer := range policy.Issuers {
				if issuer.Module != "acme" || !issuer.Challenges.HTTP.Disabled || issuer.Challenges.TLSALPN.Disabled || issuer.Challenges.TLSALPN.AlternatePort != ingress.HTTPSPort {
					t.Fatalf("unexpected ACME challenge configuration: %+v", issuer)
				}
				issuers++
			}
		}
		if issuers == 0 {
			t.Fatal("adapted config must use TLS-ALPN for automatic certificates")
		}
	}
	validate(t)
	runtime.registration.WebUpstream = "https://172.18.0.2:443"
	for _, entry := range []ingress.Config{{}, {Bridge: "172.18.0.1"}} {
		runtime.entry = entry
		err = naive.WriteConfigs(dir, runtime.assets, runtime.registration, runtime.entry)
		if err != nil {
			t.Fatal(err)
		}
		caddy, err = os.ReadFile(filepath.Join(dir, "Caddyfile"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(caddy), `reverse_proxy "https://172.18.0.2:443"`) != 1 ||
			strings.Count(string(caddy), "import exit_web") != 2 || strings.Contains(string(caddy), `respond "Welcome"`) {
			t.Fatal("public site and fallback handlers must share the configured website")
		}
		if !strings.Contains(string(caddy), "header_up X-Forwarded-Proto https") || !strings.Contains(string(caddy), `header_up X-Forwarded-Host "exit.example.com"`) {
			t.Fatal("the site must see the external HTTPS origin through cleartext fallback")
		}
		if entry.Bridge != "" {
			if strings.Count(string(caddy), "disable_http_challenge") != 1 || strings.Count(string(caddy), "alt_tlsalpn_port 28443") != 1 || !strings.Contains(string(caddy), "cert_issuer acme") {
				t.Fatal("all automatic TLS listeners behind Traefik must use TLS-ALPN on the public passthrough listener")
			}
		} else if strings.Contains(string(caddy), "disable_http_challenge") {
			t.Fatal("dedicated exits must retain the default ACME challenges")
		}
		validate(t)
	}
	runtime.registration.WebUpstream = "http://127.0.0.1:13000"
	if err := naive.WriteConfigs(dir, runtime.assets, runtime.registration, runtime.entry); err != nil {
		t.Fatal(err)
	}
	caddy, err = os.ReadFile(filepath.Join(dir, "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(caddy)
	if strings.Count(config, `reverse_proxy "http://127.0.0.1:13000"`) != 1 ||
		strings.Count(config, "import exit_web") != 2 || strings.Contains(config, "tls_server_name") ||
		!strings.Contains(config, `header_up Host "exit.example.com"`) ||
		!strings.Contains(config, "header_up X-Forwarded-Proto https") ||
		!strings.Contains(config, "header_up -Proxy-Authorization") {
		t.Fatal("local HTTP origin must share the website handler, keep the public host and omit outbound TLS")
	}
	validate(t)
	runtime.registration.TLSDir = filepath.Join(dir, "external-tls")
	err = naive.WriteConfigs(dir, runtime.assets, runtime.registration, runtime.entry)
	if err != nil {
		t.Fatal(err)
	}
	caddy, err = os.ReadFile(filepath.Join(dir, "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(caddy), "issuer acme") || strings.Count(string(caddy), "get_certificate orem_file") != 2 {
		t.Fatal("external certificates must not enable an ACME issuer")
	}

}

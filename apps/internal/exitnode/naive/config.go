package naive

import (
	"encoding/json"
	"errors"
	"fmt"

	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/keshon/orem/apps/internal/ingress"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
)

func WriteConfigs(dir, assets string, r registration.Config, entry ingress.Config) error {

	err := os.MkdirAll(filepath.Join(dir, "traffic"), 0700)
	if err != nil {
		return err
	}
	connect, err := os.ReadFile(filepath.Join(assets, "connect.caddy"))
	if err != nil {
		return err
	}
	config := strings.NewReplacer("auth:8081", "127.0.0.1:8081", "uot:1080", "127.0.0.1:1080").Replace(string(connect))
	if !strings.Contains(config, "forward_proxy @uot {") {
		return errors.New("missing NaiveProxy accounting location")
	}
	config = strings.Replace(config, "forward_proxy @uot {", fmt.Sprintf("orem_accounting @authorized %q\n        forward_proxy @uot {", filepath.Join(dir, "traffic")), 1)
	err = nodepolicy.WritePrivate(filepath.Join(dir, "connect.caddy"), []byte(config))
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(assets, "egress.json"))
	if err != nil {
		return err
	}
	var egress map[string]json.RawMessage
	err = json.Unmarshal(raw, &egress)
	if err != nil {
		return err
	}
	var inbounds []map[string]json.RawMessage
	err = json.Unmarshal(egress["inbounds"], &inbounds)
	if err != nil || len(inbounds) != 1 || string(inbounds[0]["type"]) != `"http"` || string(inbounds[0]["listen_port"]) != "1080" {
		return errors.New("unexpected UoT inbound configuration")
	}
	inbounds[0]["listen"] = json.RawMessage(`"127.0.0.1"`)
	egress["inbounds"], err = json.Marshal(inbounds)
	if err != nil {
		return err
	}
	raw, err = json.MarshalIndent(egress, "", "  ")
	if err != nil {
		return err
	}
	err = nodepolicy.WritePrivate(filepath.Join(dir, "egress.json"), raw)
	if err != nil {
		return err
	}

	// Caddy manages the public hostname once and shares that certificate across both TLS listeners.
	tlsConfig := ""
	if r.TLSDir != "" {
		tlsConfig = fmt.Sprintf("tls {\n  get_certificate orem_file %q %q\n }", r.ExitHost, filepath.Join(dir, "tls", "certificate.pem"))
	}
	publicPort := 443
	options, httpSite := "", ""
	if entry.Bridge != "" {
		publicPort = ingress.HTTPSPort
		options = fmt.Sprintf("http_port %d\n https_port %d\n default_bind %s", ingress.HTTPPort, ingress.HTTPSPort, entry.Bridge)
		httpSite = fmt.Sprintf("http://%s:%d {\n bind %s\n redir https://%s{uri}\n}\n", r.ExitHost, ingress.HTTPPort, entry.Bridge, r.ExitHost)
		if r.TLSDir == "" {
			// Traefik may own HTTP-01; TLS-ALPN follows the exit's SNI passthrough.
			options += fmt.Sprintf("\n cert_issuer acme {\n  disable_http_challenge\n  alt_tlsalpn_port %d\n }", ingress.HTTPSPort)
		}
	}
	if r.TLSDir == "" {
		options += "\n renewal_window_ratio {$OREM_TLS_RENEWAL_WINDOW:0.3333333333}\n renew_interval {$OREM_TLS_RENEW_INTERVAL:10m}"
	}
	web := "respond \"Welcome\" 200"
	if r.WebUpstream != "" {
		upstream, err := url.Parse(r.WebUpstream)
		if err != nil {
			return err
		}
		name := upstream.Hostname()
		if net.ParseIP(name) != nil {
			name = r.ExitHost
		}
		transport := ""
		if upstream.Scheme == "https" {
			transport = fmt.Sprintf("\n   transport http {\n    tls_server_name %q\n   }", name)
		}
		web = fmt.Sprintf(`@web not method CONNECT
 handle @web {
  reverse_proxy %q {
   header_up Host %q
   header_up X-Forwarded-Host %q
   header_up X-Forwarded-Proto https
   header_up -Proxy-Authorization%s
  }
 }`, r.WebUpstream, name, r.ExitHost, transport)
	}
	caddy := fmt.Sprintf(`{
 admin off
 %s
 servers 127.0.0.1:9444 {
  protocols h1 h2
  listener_wrappers {
   proxy_protocol {
    fallback_policy require
   }
   tls
  }
 }
 servers 127.0.0.1:9446 {
  protocols h1 h2c
 }
 servers {
  protocols h1 h2
 }
 log {
  exclude http.log.error
 }
}
import connect.caddy
(exit_web) {
 %s
}
(cover_web) {
 route {
  @connect method CONNECT
  respond @connect 405
  @control path /panel /panel/* /session /logout /details /setup /setup/* /users /users/* /operations/* /subscriptions /subscriptions/* /exit-policy /exit-policy/* /relay-enroll /relay-renew /.well-known/naive-relay-control /.well-known/naive-relay-control/* /.well-known/naive-relay-ready
  respond @control 404
  import exit_web
 }
}
:%d, %s {
 %s
 import naive_connect direct
 handle /relay-enroll {
  reverse_proxy 127.0.0.1:8082 {
   rewrite /enroll
  }
 }
 handle /relay-renew {
  reverse_proxy 127.0.0.1:8082 {
   rewrite /renew
  }
 }
 handle_path /.well-known/naive-relay-control/* {
  reverse_proxy 127.0.0.1:8082
 }
 import exit_web
}
https://:9444, https://%s:9444 {
 bind 127.0.0.1
 %s
 import naive_connect enrolled:{remote_host}
 handle /.well-known/naive-relay-ready {
  reverse_proxy 127.0.0.1:8081 {
   rewrite /relay-ready
   header_up X-Naive-Ingress enrolled:{remote_host}
  }
 }
 respond 404
}
http://:9446 {
 bind 127.0.0.1
 import cover_web
}
 %s
`, options, web, publicPort, r.ExitHost, tlsConfig, r.ExitHost, tlsConfig, httpSite)
	return nodepolicy.WritePrivate(filepath.Join(dir, "Caddyfile"), []byte(caddy))
}

// Wait for the owned gateway and engine sockets before acknowledgement.

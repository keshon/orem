package ingress

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/registration"
)

// Exercise the real Traefik routers without contacting a public ACME CA.
func TestTraefikACMEPassthrough(t *testing.T) {
	binary := os.Getenv("OREM_TEST_TRAEFIK")
	if binary == "" {
		t.Skip("set OREM_TEST_TRAEFIK to run the Traefik integration test")
	}
	var exitRequests atomic.Int32
	exitHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exitRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer exitHTTP.Close()
	exitTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	exitTLS.TLS = &tls.Config{NextProtos: []string{"acme-tls/1", "http/1.1"}}
	exitTLS.StartTLS()
	defer exitTLS.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "existing website")
	}))
	defer other.Close()
	ca := httptest.NewServer(http.NotFoundHandler())
	defer ca.Close()

	dir := t.TempDir()
	config := Config{Bridge: "172.18.0.1", HTTPEntry: "web", HTTPSEntry: "websecure", Directory: dir}
	path, route, err := config.routeConfig(registration.Config{ID: "exit", ExitHost: "exit.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	route = strings.ReplaceAll(route, "http://"+config.HTTPAddress(), exitHTTP.URL)
	route = strings.ReplaceAll(route, config.TLSAddress(), exitTLS.Listener.Addr().String())
	route += fmt.Sprintf(`
[http.routers.other]
  rule = "Host(`+"`site.example.com`"+`)"
  entryPoints = ["web"]
  service = "other"
[http.routers.other-tls]
  rule = "Host(`+"`site.example.com`"+`)"
  entryPoints = ["websecure"]
  service = "other"
  [http.routers.other-tls.tls]
[[http.services.other.loadBalancer.servers]]
  url = %q
`, other.URL)
	err = os.WriteFile(path, []byte(route), 0600)
	if err != nil {
		t.Fatal(err)
	}
	addresses := make([]string, 2)
	for i := range addresses {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addresses[i] = listener.Addr().String()
		listener.Close()
	}
	log, err := os.Create(filepath.Join(t.TempDir(), "traefik.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(binary,
		"--global.checknewversion=false", "--global.sendanonymoususage=false",
		"--entrypoints.web.address="+addresses[0], "--entrypoints.websecure.address="+addresses[1],
		"--providers.file.directory="+dir,
		"--certificatesresolvers.test.acme.httpchallenge.entrypoint=web",
		"--certificatesresolvers.test.acme.caserver="+ca.URL,
		"--certificatesresolvers.test.acme.storage="+filepath.Join(t.TempDir(), "acme.json"))
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			raw, readErr := os.ReadFile(log.Name())
			if readErr == nil {
				t.Log(string(raw))
			}
		}
	}()

	// The certificate and ALPN must both belong to the backend, not Traefik.
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, dialErr := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addresses[1], &tls.Config{
			ServerName: "exit.example.com", NextProtos: []string{"acme-tls/1"},
			InsecureSkipVerify: true, // Local fixture certificate, compared explicitly below.
		})
		if dialErr == nil {
			state := conn.ConnectionState()
			conn.Close()
			if state.NegotiatedProtocol != "acme-tls/1" || !state.PeerCertificates[0].Equal(exitTLS.Certificate()) {
				t.Fatal("Traefik intercepted the exit TLS-ALPN challenge")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(dialErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	for _, host := range []string{"exit.example.com", "site.example.com"} {
		request, err := http.NewRequest(http.MethodGet, "http://"+addresses[0]+"/.well-known/acme-challenge/local-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Host = host
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("Traefik's HTTP-01 handler lost ownership for %s: %d", host, response.StatusCode)
		}
	}
	if exitRequests.Load() != 0 {
		t.Fatal("HTTP-01 leaked to Caddy instead of remaining with Traefik")
	}
	request, err := http.NewRequest(http.MethodGet, "http://"+addresses[0]+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "site.example.com"
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "existing website" {
		t.Fatalf("existing website broken: status=%d body=%q error=%v", response.StatusCode, body, err)
	}
}

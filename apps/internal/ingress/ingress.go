// Package ingress configures a dedicated or existing Traefik public entrypoint.
package ingress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
)

const (
	HTTPPort  = 28480
	HTTPSPort = 28443
)

type Config struct {
	Bridge     string `json:"bridge"`
	HTTPEntry  string `json:"httpEntry"`
	HTTPSEntry string `json:"httpsEntry"`
	Directory  string `json:"directory"`
}

func (c Config) TLSAddress() string {
	if c.Bridge == "" {
		return "127.0.0.1:443"
	}
	return net.JoinHostPort(c.Bridge, strconv.Itoa(HTTPSPort))
}

func (c Config) HTTPAddress() string { return net.JoinHostPort(c.Bridge, strconv.Itoa(HTTPPort)) }

func Load(dir string) (Config, error) {
	var config Config
	raw, err := os.ReadFile(filepath.Join(dir, "ingress.json"))
	if err != nil {
		return config, err
	}
	err = json.Unmarshal(raw, &config)
	if err != nil {
		return config, err
	}
	err = config.validate()
	return config, err
}

func (c Config) validate() error {
	ip, err := netip.ParseAddr(c.Bridge)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || c.HTTPEntry == "" || c.HTTPSEntry == "" || !filepath.IsAbs(c.Directory) || filepath.Clean(c.Directory) != c.Directory {
		return errors.New("invalid Traefik ingress configuration")
	}
	return nil
}

type container struct {
	Config struct {
		Env, Cmd []string
		Image    string
	}
	Mounts          []struct{ Source, Destination, Type string }
	NetworkSettings struct {
		Ports    map[string][]struct{ HostPort string }
		Networks map[string]struct{ Gateway string }
	}
}

// Discover finds the running Traefik that owns public TCP 80/443 and a watched, bind-mounted file directory.
func Discover(ctx context.Context) (Config, error) {
	raw, err := exec.CommandContext(ctx, "docker", "ps", "--format", "{{.ID}} {{.Image}}").Output()
	if err != nil {
		return Config{}, fmt.Errorf("list containers: %w", err)
	}
	var matches []Config
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		image := strings.Split(filepath.Base(fields[1]), ":")[0]
		if image != "traefik" {
			continue
		}
		raw, err = exec.CommandContext(ctx, "docker", "inspect", fields[0]).Output()
		if err != nil {
			return Config{}, fmt.Errorf("inspect Traefik: %w", err)
		}
		var containers []container
		err = json.Unmarshal(raw, &containers)
		if err != nil || len(containers) != 1 {
			return Config{}, errors.New("invalid Traefik container metadata")
		}
		config, err := containers[0].ingress()
		if err != nil {
			return Config{}, err
		}
		matches = append(matches, config)
	}
	if len(matches) != 1 {
		return Config{}, errors.New("expected one running Traefik with public HTTP and HTTPS entrypoints")
	}
	return matches[0], nil
}

func (c container) ingress() (Config, error) {
	settings := make(map[string]string)
	for _, env := range c.Config.Env {
		key, value, ok := strings.Cut(env, "=")
		if ok && strings.HasPrefix(key, "TRAEFIK_") {
			settings[strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(key, "TRAEFIK_"), "_", "."))] = value
		}
	}
	for _, arg := range c.Config.Cmd {
		key, value, ok := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if ok {
			settings[strings.ToLower(key)] = value
		}
	}
	var config Config
	folder := settings["providers.file.directory"]
	if folder == "" || strings.EqualFold(settings["providers.file.watch"], "false") {
		return config, errors.New("Traefik requires its watched file-provider directory")
	}
	for _, mount := range c.Mounts {
		if mount.Type == "bind" && filepath.Clean(mount.Destination) == filepath.Clean(folder) {
			config.Directory = mount.Source
		}
	}
	for key, value := range settings {
		entry, ok := strings.CutPrefix(key, "entrypoints.")
		if !ok || !strings.HasSuffix(entry, ".address") {
			continue
		}
		name := strings.TrimSuffix(entry, ".address")
		_, port, err := net.SplitHostPort(strings.TrimSuffix(value, "/tcp"))
		if err != nil {
			continue
		}
		for _, mapping := range c.NetworkSettings.Ports[port+"/tcp"] {
			switch mapping.HostPort {
			case "80":
				config.HTTPEntry = name
			case "443":
				config.HTTPSEntry = name
			}
		}
	}
	if len(c.NetworkSettings.Networks) == 1 {
		for _, network := range c.NetworkSettings.Networks {
			config.Bridge = network.Gateway
		}
	} else if network, ok := c.NetworkSettings.Networks["proxy"]; ok {
		config.Bridge = network.Gateway
	}
	return config, config.validate()
}

// Publish owns exactly one dynamic file per registration. A different existing file is a conflict.
func (c Config) Publish(registration nodes.Registration) error {
	err := c.validate()
	if err != nil {
		return err
	}
	if !nodes.ValidID(registration.ID) || !nodes.ValidHost(registration.ExitHost) {
		return errors.New("invalid exit ingress registration")
	}
	name := "orem-" + registration.ID
	ruleHTTP := "Host(`" + registration.ExitHost + "`)"
	ruleTLS := "HostSNI(`" + registration.ExitHost + "`)"
	config := fmt.Sprintf(`
[http.routers.%s]
  rule = %q
  entryPoints = [%q]
  service = %q
[http.services.%s.loadBalancer]
  passHostHeader = true
  [[http.services.%s.loadBalancer.servers]]
    url = %q
[tcp.routers.%s]
  rule = %q
  entryPoints = [%q]
  service = %q
  [tcp.routers.%s.tls]
    passthrough = true
[[tcp.services.%s.loadBalancer.servers]]
  address = %q
`, name, ruleHTTP, c.HTTPEntry, name, name, name, "http://"+c.HTTPAddress(), name, ruleTLS, c.HTTPSEntry, name, name, name, c.TLSAddress())
	path := filepath.Join(c.Directory, name+".toml")
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("Traefik configuration path is not a regular file")
		}
		existing, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(existing) != config {
			return errors.New("existing Traefik configuration differs")
		}
		return os.Chmod(path, 0644)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err = nodepolicy.WritePrivate(path, []byte(config))
	if err != nil {
		return err
	}
	return os.Chmod(path, 0644)
}

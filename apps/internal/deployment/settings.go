package deployment

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var settingsKeys = strings.Fields("NAIVE_DOMAIN ACME_EMAIL TRAEFIK_MODE PROXY_NETWORK HTTP_ENTRYPOINT HTTPS_ENTRYPOINT TRAEFIK_IMAGE TZ RELAY_ADDRESS ROUTE_ACCESS STACK_UID STACK_GID STACK_PANEL STACK_ENROLLMENT ENROLLMENT_BIND ENROLLMENT_PORT ENROLLMENT_URL ENROLLMENT_GATEWAY ENROLLMENT_GATEWAY_NAME ENROLLMENT_IMAGE ENROLLMENT_IMAGE_ARCHIVE ENROLLMENT_IMAGE_SHA256 OREM_NODE_IMAGE OREM_PANEL_IMAGE OREM_CADDY_IMAGE OREM_AUTH_IMAGE OREM_REGISTRY_USERNAME OREM_REGISTRY_PASSWORD OREM_REGISTRY_TOKEN_HOST")

func LoadSettings(root, action string) error {
	path := filepath.Join(root, ".env")
	raw, err := os.ReadFile(path)
	missing := errors.Is(err, os.ErrNotExist)
	if err != nil && !missing {
		return err
	}
	if missing && action != "setup" && action != "generate" {
		return errors.New("run sh ctl setup or copy .env.example to .env")
	}
	allowed := map[string]bool{}
	for _, key := range settingsKeys {
		allowed[key] = true
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !allowed[key] {
			return fmt.Errorf("invalid .env setting: %s", key)
		}
		if err = os.Setenv(key, value); err != nil {
			return err
		}
	}
	defaults := map[string]string{"TRAEFIK_MODE": "bundled", "PROXY_NETWORK": "proxy", "HTTP_ENTRYPOINT": "http", "HTTPS_ENTRYPOINT": "https", "TRAEFIK_IMAGE": "traefik:v3.7.17", "TZ": "Europe/Moscow", "ROUTE_ACCESS": "off", "STACK_PANEL": "off", "STACK_ENROLLMENT": "off"}
	for key, value := range defaults {
		if os.Getenv(key) == "" {
			if err = os.Setenv(key, value); err != nil {
				return err
			}
		}
	}
	if missing {
		reader := bufio.NewReader(os.Stdin)
		for _, field := range []struct{ key, prompt string }{{"NAIVE_DOMAIN", "Public hostname (for example notes.example.com): "}, {"ACME_EMAIL", "Certificate contact email: "}} {
			if os.Getenv(field.key) != "" {
				continue
			}
			fmt.Print(field.prompt)
			value, readErr := reader.ReadString('\n')
			if readErr != nil {
				return readErr
			}
			if err = os.Setenv(field.key, strings.TrimSpace(value)); err != nil {
				return err
			}
		}
	}
	if err = validateSettings(); err != nil {
		return err
	}
	if !missing {
		return nil
	}
	f, err := os.CreateTemp(root, ".env.")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	for _, key := range []string{"NAIVE_DOMAIN", "ACME_EMAIL", "TRAEFIK_MODE", "PROXY_NETWORK", "HTTP_ENTRYPOINT", "HTTPS_ENTRYPOINT", "TRAEFIK_IMAGE", "TZ", "RELAY_ADDRESS"} {
		if _, err = fmt.Fprintf(f, "%s=%s\n", key, os.Getenv(key)); err != nil {
			f.Close()
			return err
		}
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func validateSettings() error {
	patterns := map[string]string{"NAIVE_DOMAIN": `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`, "ACME_EMAIL": `^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$`, "PROXY_NETWORK": `^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`, "HTTP_ENTRYPOINT": `^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`, "HTTPS_ENTRYPOINT": `^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`, "TRAEFIK_IMAGE": `^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$`, "TZ": `^[a-zA-Z0-9_+/-]+$`}
	for key, pattern := range patterns {
		if !regexp.MustCompile(pattern).MatchString(os.Getenv(key)) {
			return fmt.Errorf("invalid %s", key)
		}
	}
	if len(os.Getenv("NAIVE_DOMAIN")) > 253 {
		return errors.New("hostname is too long")
	}
	mode := os.Getenv("TRAEFIK_MODE")
	if mode != "bundled" && mode != "external" {
		return errors.New("invalid ingress mode")
	}
	http, https := os.Getenv("HTTP_ENTRYPOINT"), os.Getenv("HTTPS_ENTRYPOINT")
	if http == https || mode == "bundled" && (http != "http" || https != "https") {
		return errors.New("invalid ingress entrypoints")
	}
	if value := os.Getenv("RELAY_ADDRESS"); value != "" {
		addr, err := netip.ParseAddr(value)
		if err != nil || !addr.Is4() {
			return errors.New("invalid relay IPv4 address")
		}
	}
	for _, key := range []string{"ROUTE_ACCESS", "STACK_PANEL", "STACK_ENROLLMENT"} {
		value := os.Getenv(key)
		if value != "on" && value != "off" {
			return fmt.Errorf("invalid %s", key)
		}
	}
	if os.Getenv("STACK_ENROLLMENT") == "on" && os.Getenv("STACK_PANEL") != "on" {
		return errors.New("enrollment requires panel")
	}
	return nil
}

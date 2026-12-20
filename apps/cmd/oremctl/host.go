package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/stackstate"
)

const help = `Usage: sh ctl COMMAND [ARG]
  setup | generate | validate | up | down | status | logs | client | check
  backup FILE | restore FILE DIRECTORY | renewal-alert-test | topology
  user add|remove|rename|enable|disable|password-rotate|details|list|link|routes|subscription|subscription-rotate|subscription-revoke
  route create|edit|create-to|rename|remove|exit|node-label
  node list|review|apply|replace-key|prepare-identity|register-relay|upstream
`

func hostCommand(root string, args []string) error {
	if len(args) == 0 || len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		fmt.Print(help)
		return nil
	}
	action := args[0]
	args = args[1:]
	if action == "backup" && len(args) == 1 {
		return run([]string{"backup", root, args[0]})
	}
	if action == "restore" && len(args) == 2 {
		return run(append([]string{"restore"}, args...))
	}
	if err := loadSettings(root, action); err != nil {
		return err
	}
	switch action {
	case "node":
		return nodeCommand(args)
	case "user", "users":
		return hostUser(root, action, args)
	case "route":
		if len(args) < 2 {
			return errors.New("expected route operation and ID")
		}
		switch args[0] {
		case "replace-protocols", "adopt-master", "enable-protocols", "create-to-protocols":
			if os.Getenv("CTL_VERIFIED_PROTOCOL_ROUTE") != "1" {
				return errors.New("use Setup to verify protocol routes")
			}
		}
		if args[0] == "remove" && os.Getenv("STACK_PANEL") == "on" && os.Getenv("CTL_LOCAL_ROUTE_REMOVE") != "1" {
			return nodeCommand(append([]string{"remove-route"}, args[1:]...))
		}
		output, err := controller.Route(root, args[0], args[1:])
		if err == nil {
			fmt.Print(output)
		}
		return err
	case "topology":
		if len(args) != 0 {
			return errors.New("expected one command")
		}
		catalog, err := stackstate.ReadCatalog(root)
		if err != nil {
			return err
		}
		fmt.Print(catalog.Topology())
		return nil
	case "subscription-feed":
		if len(args) != 0 {
			return errors.New("expected no arguments")
		}
		path := filepath.Join(root, ".state", "routes.conf")
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			path = filepath.Join(root, "routes.conf")
		}
		return run([]string{"feed", path, filepath.Join(root, ".state", "users")})
	case "setup", "generate", "client", "validate", "up", "down", "status", "logs", "check", "renewal-alert-test":
		if len(args) != 0 {
			return errors.New("expected one command")
		}
		return deploy(root, action)
	default:
		return errors.New("unknown command")
	}
}

func hostUser(root, action string, args []string) error {
	if action == "users" {
		if len(args) != 0 {
			return errors.New("unexpected arguments")
		}
		args = []string{"list"}
	}
	if len(args) == 0 {
		args = []string{"list"}
	}
	operation := args[0]
	args = args[1:]
	name := ""
	switch operation {
	case "list":
		if len(args) != 0 {
			return errors.New("unexpected arguments")
		}
	case "details":
		if len(args) > 1 || len(args) == 1 && args[0] != "--routes" {
			return errors.New("invalid details arguments")
		}
	case "routes", "link", "rename", "add", "remove", "enable", "disable", "password-rotate", "subscription", "subscription-rotate", "subscription-revoke", "available-routes":
		if len(args) == 0 {
			return errors.New("expected user name")
		}
		name, args = args[0], args[1:]
		switch operation {
		case "routes":
			if len(args) == 1 && args[0] == "--all" {
				break
			}
			for _, id := range args {
				if !routeID.MatchString(id) {
					return errors.New("invalid route ID")
				}
			}
			if len(strings.Join(args, " ")) > 4096 {
				return errors.New("too many routes")
			}
		case "rename":
			if len(args) != 1 {
				return errors.New("expected new user name")
			}
		case "link":
			if len(args) > 1 {
				return errors.New("expected optional route")
			}
		default:
			if len(args) != 0 {
				return errors.New("unexpected user arguments")
			}
		}
	default:
		return errors.New("unknown user command")
	}
	output, err := controller.User(root, operation, name, args)
	if err == nil {
		fmt.Print(output)
	}
	return err
}

var settingsKeys = strings.Fields("NAIVE_DOMAIN ACME_EMAIL TRAEFIK_MODE PROXY_NETWORK HTTP_ENTRYPOINT HTTPS_ENTRYPOINT TRAEFIK_IMAGE TZ RELAY_ADDRESS ROUTE_ACCESS STACK_UID STACK_GID STACK_PANEL STACK_ENROLLMENT ENROLLMENT_BIND ENROLLMENT_PORT ENROLLMENT_URL ENROLLMENT_GATEWAY ENROLLMENT_GATEWAY_NAME ENROLLMENT_IMAGE ENROLLMENT_IMAGE_ARCHIVE ENROLLMENT_IMAGE_SHA256")

func loadSettings(root, action string) error {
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

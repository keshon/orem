// Package stackstate decodes controller state and validates account and route changes.
package stackstate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// ReadCatalog opens the current catalog using the same dotenv precedence as ctl.
func ReadCatalog(root string) (Catalog, error) {
	values := map[string]string{"NAIVE_DOMAIN": os.Getenv("NAIVE_DOMAIN"), "RELAY_ADDRESS": os.Getenv("RELAY_ADDRESS"), "TRAEFIK_MODE": os.Getenv("TRAEFIK_MODE"), "ROUTE_ACCESS": os.Getenv("ROUTE_ACCESS")}
	raw, err := os.ReadFile(filepath.Join(root, ".env"))
	if err != nil {
		return Catalog{}, err
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return Catalog{}, errors.New("invalid stack environment")
		}
		if _, known := values[key]; known {
			values[key] = value
		}
	}
	if !validHost(values["NAIVE_DOMAIN"]) {
		return Catalog{}, errors.New("invalid stack hostname")
	}
	if values["TRAEFIK_MODE"] == "" {
		values["TRAEFIK_MODE"] = "bundled"
	}
	if values["TRAEFIK_MODE"] != "bundled" && values["TRAEFIK_MODE"] != "external" {
		return Catalog{}, errors.New("invalid ingress mode")
	}
	if values["ROUTE_ACCESS"] == "" {
		values["ROUTE_ACCESS"] = "off"
	}
	if values["ROUTE_ACCESS"] != "off" && values["ROUTE_ACCESS"] != "on" {
		return Catalog{}, errors.New("invalid route access mode")
	}
	path := filepath.Join(root, ".state", "routes.conf")
	_, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		path = filepath.Join(root, "routes.conf")
	} else if err != nil {
		return Catalog{}, err
	}
	c, err := LoadCatalog(path, values["NAIVE_DOMAIN"], values["RELAY_ADDRESS"], values["TRAEFIK_MODE"])
	if err != nil {
		return Catalog{}, err
	}
	c.RouteAccess = values["ROUTE_ACCESS"] == "on"
	return c, nil
}

type Stack struct {
	Catalog  Catalog
	Accounts []Account
}

func Read(root string) (Stack, error) {
	catalog, err := ReadCatalog(root)
	if err != nil {
		return Stack{}, err
	}
	accounts, err := LoadAccounts(filepath.Join(root, ".state", "users"))
	if err != nil {
		return Stack{}, err
	}
	return Stack{catalog, accounts}, nil
}

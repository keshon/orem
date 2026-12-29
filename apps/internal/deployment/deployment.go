// Package deployment owns the host Compose lifecycle.
package deployment

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/gateway"
)

func Run(root, action string) error {
	switch action {
	case "setup", "generate", "client", "validate", "up":
		lock, err := controller.PrepareDeployment(root)
		if err != nil {
			return err
		}
		defer lock.Close()
		fmt.Printf("Private client files: %s/clients/ (one directory per user).\n", root)
	}
	switch action {
	case "generate", "client":
		return nil
	case "check":
		client := http.Client{Timeout: 30 * time.Second}
		response, err := client.Get("https://" + os.Getenv("NAIVE_DOMAIN") + "/")
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode >= 400 {
			return fmt.Errorf("public HTTPS site: %s", response.Status)
		}
		fmt.Println("Public HTTPS site responds with a trusted certificate. Test the authenticated tunnel from your client separately.")
		return nil
	}
	d := deployment{root: root}
	if err := d.docker(true, "compose", "version"); err != nil {
		return fmt.Errorf("Docker Compose v2 required: %w", err)
	}
	if err := d.docker(true, "info"); err != nil {
		return fmt.Errorf("Docker daemon unavailable: %w", err)
	}
	if err := d.compose("config", "--quiet"); err != nil {
		return err
	}
	mode := os.Getenv("TRAEFIK_MODE")
	state := filepath.Join(root, ".state")
	marker := filepath.Join(state, "deployed-mode")
	live := filepath.Join(state, "live-auth")
	switch action {
	case "setup", "up", "validate":
		previous, err := os.ReadFile(marker)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if action != "validate" && err == nil && strings.TrimSpace(string(previous)) != mode {
			return errors.New("stop previous deployment before switching TRAEFIK_MODE")
		}
		network := os.Getenv("PROXY_NETWORK")
		if err = d.docker(true, "network", "inspect", network); err != nil {
			if mode != "bundled" {
				return errors.New("external proxy network does not exist")
			}
			if err = d.docker(true, "network", "create", network); err != nil {
				return err
			}
		}
		for _, dir := range []string{"data", "data/caddy", "data/config"} {
			path := filepath.Join(root, dir)
			info, statErr := os.Lstat(path)
			if statErr == nil && !info.IsDir() {
				return fmt.Errorf("%s must be a directory", dir)
			}
			if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return statErr
			}
			if err = os.MkdirAll(path, 0700); err != nil {
				return err
			}
			if err = os.Chmod(path, 0700); err != nil {
				return err
			}
		}
		cmd := exec.Command("docker", d.composeArgs("config", "--services")...)
		cmd.Dir, cmd.Stderr = root, os.Stderr
		output, err := cmd.Output()
		if err != nil {
			return err
		}
		build, err := buildServices(strings.Fields(string(output)))
		if err != nil {
			return err
		}
		if slices.Contains(build, "enrollment-issuer") {
			if err = PreparePKI(root); err != nil {
				return err
			}
		}
		if err = d.compose(build...); err != nil {
			return err
		}
		if err = d.compose("run", "--rm", "--no-deps", "naive", "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"); err != nil {
			return err
		}
		if action == "validate" {
			return nil
		}
		if err = d.compose("up", "-d", "--wait", "--wait-timeout", "180"); err != nil {
			return err
		}
		if err = os.WriteFile(marker, []byte(mode+"\n"), 0600); err != nil {
			return err
		}
		if err = os.WriteFile(live, nil, 0600); err != nil {
			return err
		}
		fmt.Println("Containers are healthy. Certificate issuance may still be in progress.\nRun: sh ctl check")
		return nil
	case "down":
		if err := d.compose("--profile", "bundled", "down"); err != nil {
			return err
		}
		for _, path := range []string{marker, live} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	case "status":
		return d.compose("ps")
	case "logs":
		return d.compose("logs", "--tail", "100")
	case "renewal-alert-test":
		if os.Getenv("STACK_ENROLLMENT") != "on" {
			return errors.New("enable STACK_ENROLLMENT first")
		}
		return d.compose("run", "--rm", "--no-deps", "gateway-renewal", "-mode", "renewal-alert-test")
	}
	return errors.New("unknown deployment operation")
}

type deployment struct{ root string }

func (d deployment) docker(quiet bool, args ...string) error {
	cmd := exec.Command("docker", args...)
	cmd.Dir = d.root
	cmd.Stdin = os.Stdin
	if !quiet {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	return cmd.Run()
}

func (d deployment) compose(args ...string) error {
	return d.docker(false, d.composeArgs(args...)...)
}

func buildServices(active []string) ([]string, error) {
	if !slices.Contains(active, "naive") || (os.Getenv("STACK_PANEL") == "on" && !slices.Contains(active, "panel")) {
		return nil, errors.New("required controller service missing from active Compose model")
	}
	build := []string{"build", "naive"}
	for _, service := range []string{"auth", "panel", "enrollment-issuer"} {
		if slices.Contains(active, service) {
			build = append(build, service)
		}
	}
	return build, nil
}

func (d deployment) composeArgs(args ...string) []string {
	project := os.Getenv("STACK_PROJECT")
	if project == "" {
		project = "naive-proxy-stack"
	}
	base := []string{"compose", "--project-directory", d.root, "--env-file", filepath.Join(d.root, ".env"), "-p", project, "-f", filepath.Join(d.root, "compose.yaml")}
	if os.Getenv("STACK_ENROLLMENT") == "on" {
		base = append(base, "-f", filepath.Join(d.root, "deploy/exit/enrollment.compose.yaml"), "--profile", "enrollment")
	}
	override := filepath.Join(d.root, "compose.override.yaml")
	if _, err := os.Stat(override); err == nil {
		base = append(base, "-f", override)
	}
	if os.Getenv("STACK_PANEL") == "on" {
		base = append(base, "--profile", "panel")
	}
	if os.Getenv("TRAEFIK_MODE") == "bundled" {
		base = append(base, "--profile", "bundled")
	}
	return append(base, args...)
}

func PreparePKI(root string) error {
	uid, gid := 0, 0
	var err error
	if value := os.Getenv("STACK_UID"); value != "" {
		uid, err = strconv.Atoi(value)
		if err != nil || uid < 0 {
			return errors.New("invalid STACK_UID")
		}
	}
	if value := os.Getenv("STACK_GID"); value != "" {
		gid, err = strconv.Atoi(value)
		if err != nil || gid < 0 {
			return errors.New("invalid STACK_GID")
		}
	}
	return gateway.PrepareCompose(root, os.Getenv("ENROLLMENT_GATEWAY_NAME"), uid, gid)
}

package deployment

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// BootstrapExit installs a legacy Compose registration without replacing an enrolled identity.
func BootstrapExit(root string, input io.Reader) error {
	scanner := bufio.NewScanner(input)
	values := make([]string, 4)
	for i := range values {
		if !scanner.Scan() {
			return errors.New("expected node ID, policy URL, token and public key on stdin")
		}
		values[i] = scanner.Text()
	}
	node, source, token, key := values[0], values[1], values[2], values[3]
	if !regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`).MatchString(node) {
		return errors.New("invalid node ID")
	}
	address, err := url.Parse(source)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" || address.Path != "/exit-policy/"+node || !regexp.MustCompile(`^[a-zA-Z0-9.-]+$`).MatchString(address.Host) {
		return errors.New("invalid policy URL")
	}
	for _, value := range []string{token, key} {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 32 || strings.ToLower(value) != value {
			return errors.New("invalid registration token or public key")
		}
	}
	tlsDir := os.Getenv("EXIT_TLS_DIR")
	if tlsDir == "" {
		tlsDir = filepath.Join(root, "tls")
	}
	if !filepath.IsAbs(tlsDir) {
		tlsDir = filepath.Join(root, tlsDir)
	}
	tlsDir, err = filepath.EvalSymlinks(tlsDir)
	if err != nil {
		return err
	}
	for _, name := range []string{"cert.pem", "key.pem"} {
		info, err := os.Stat(filepath.Join(tlsDir, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("set EXIT_TLS_DIR to a directory containing cert.pem and key.pem")
		}
	}
	bind := os.Getenv("EXIT_BIND")
	if bind == "" {
		bind = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(bind)
	if err != nil || !ip.Is4() {
		return errors.New("set EXIT_BIND to the serving IPv4 address")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9/_:.,-]+$`).MatchString(root + ":" + tlsDir) {
		return errors.New("invalid checkout or TLS directory path")
	}
	dir := filepath.Join(root, "data", "node-policy")
	envPath := filepath.Join(root, ".env.node")
	keyPath := filepath.Join(dir, "public.key")
	for _, path := range []string{filepath.Join(root, "data"), dir, envPath, keyPath} {
		info, err := os.Lstat(path)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symbolic link at %s", path)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	err = os.MkdirAll(dir, 0700)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(root, ".exit-bootstrap-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	draftEnv := filepath.Join(work, "node.env")
	draftKey := filepath.Join(work, "public.key")
	raw := fmt.Sprintf("EXIT_NODE_ID=%s\nEXIT_NODE_POLICY_URL=%s\nEXIT_NODE_TOKEN=%s\nEXIT_NODE_ENV_FILE=%s\nEXIT_PUBLIC_KEY=%s\nEXIT_TLS_DIR=%s\nEXIT_BIND=%s\n", node, source, token, envPath, keyPath, tlsDir, bind)
	err = os.WriteFile(draftEnv, []byte(raw), 0600)
	if err != nil {
		return err
	}
	err = os.WriteFile(draftKey, []byte(key+"\n"), 0600)
	if err != nil {
		return err
	}
	for path, want := range map[string][]byte{envPath: []byte(raw), keyPath: []byte(key + "\n")} {
		existing, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, want) {
			return fmt.Errorf("existing %s differs; keep the existing registration", path)
		}
	}
	d := deployment{root: root}
	previous, hadEnv := os.LookupEnv("EXIT_NODE_ENV_FILE")
	if err = os.Setenv("EXIT_NODE_ENV_FILE", draftEnv); err != nil {
		return err
	}
	err = d.docker(false, "compose", "--env-file", draftEnv, "-f", "deploy/exit/managed/compose.yaml", "config", "--quiet")
	if hadEnv {
		_ = os.Setenv("EXIT_NODE_ENV_FILE", previous)
	} else {
		_ = os.Unsetenv("EXIT_NODE_ENV_FILE")
	}
	if err != nil {
		return err
	}
	for _, file := range []struct{ source, destination string }{{draftKey, keyPath}, {draftEnv, envPath}} {
		err = os.Link(file.source, file.destination)
		if errors.Is(err, os.ErrExist) {
			current, readErr := os.ReadFile(file.destination)
			expected, sourceErr := os.ReadFile(file.source)
			if readErr == nil && sourceErr == nil && bytes.Equal(current, expected) {
				continue
			}
		}
		if err != nil {
			return err
		}
	}
	return d.docker(false, "compose", "--env-file", envPath, "-f", "deploy/exit/managed/compose.yaml", "up", "-d", "--build")
}

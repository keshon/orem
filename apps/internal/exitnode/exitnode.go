// Package exitnode runs the exit policy commands shared by the node executable.
package exitnode

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/agent"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func Run(args []string) error {
	flags := flag.NewFlagSet("exit", flag.ContinueOnError)
	mode := flags.String("mode", "sync", "sync, publish or serve")
	node := flags.String("node", "", "stable exit node ID")
	dir := flags.String("state", ".state", "dedicated exit state directory")
	source := flags.String("source", "", "authenticated HTTPS policy URL")
	keyFile := flags.String("key", "", "hex Ed25519 public key for sync or private key for publish")
	registry := flags.String("registry", ".state/users", "registry file for policy publication")
	version := flags.Uint64("version", 0, "monotonically increasing policy version to publish")
	listen := flags.String("listen", "127.0.0.1:8093", "policy publisher listen address")
	cert := flags.String("tls-cert", "", "TLS certificate for publish server")
	tlsKey := flags.String("tls-key", "", "TLS private key for publish server")
	output := flags.String("out", "", "private path for published snapshot")
	interval := flags.Duration("interval", 15*time.Second, "policy polling interval")
	relayPort := flags.Uint("relay-port", 0, "managed relay gateway port to advertise to the master")
	err := flags.Parse(args)
	if err != nil {
		return err
	}

	if *mode == "serve" {
		return servePolicy(*listen, *cert, *tlsKey, *output, os.Getenv("EXIT_NODE_TOKEN"))
	}

	var key []byte
	if *mode == "sync" || *mode == "publish" {
		raw, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		key, err = hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return errors.New("invalid hex signing key")
		}
	}
	switch *mode {
	case "publish":
		if *output == "" {
			return errors.New("publish requires an output file")
		}
		data, err := os.ReadFile(*registry)
		if err != nil {
			return err
		}
		signed, err := nodepolicy.Sign(*node, *version, data, ed25519.PrivateKey(key))
		if err != nil {
			return err
		}
		err = nodepolicy.WritePrivate(*output, signed)
		if err != nil {
			return err
		}
	case "sync":
		address, err := url.Parse(*source)
		token := os.Getenv("EXIT_NODE_TOKEN")
		if value := os.Getenv("EXIT_RELAY_PORT"); value != "" && *relayPort == 0 {
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return errors.New("invalid EXIT_RELAY_PORT")
			}
			*relayPort = uint(port)
		}
		if *interval <= 0 {
			return errors.New("policy polling interval must be positive")
		}
		if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil ||
			address.RawQuery != "" || address.Fragment != "" || token == "" ||
			len(key) != ed25519.PublicKeySize || *node == "" || *relayPort > 65535 {
			return errors.New("sync requires a node ID, HTTPS source, bearer token, public key and positive interval")
		}
		err = os.MkdirAll(*dir, 0700)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		source := nodepolicy.Source{URL: address, Token: token, Dir: *dir, Node: *node, Key: ed25519.PublicKey(key), RelayPort: uint16(*relayPort)}
		agent.Run(ctx, source, registryRuntime{source: source}, *interval)
	default:
		return errors.New("unknown mode")
	}
	return nil
}

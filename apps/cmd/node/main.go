// Command node runs OREM traffic node capabilities.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/exitnode"
	"github.com/keshon/orem/apps/internal/nodeinstall"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
	"github.com/keshon/orem/apps/internal/relay"
)

var version = "dev"

func main() {
	args := os.Args[1:]
	var err error
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(version)
	} else if len(args) == 1 && args[0] == "capabilities" {
		fmt.Println(nodepolicy.MTLSCapability, nodepolicy.TCPPeerCapability, "naive-hysteria-v1")
	} else if len(args) >= 2 && args[0] == "upgrade" {
		flags := flag.NewFlagSet("upgrade", flag.ContinueOnError)
		id := flags.String("node", "", "installed node ID")
		digest := flags.String("digest", "", "immutable image digest")
		err = flags.Parse(args[2:])
		if err == nil && flags.NArg() != 0 {
			err = errors.New("unexpected upgrade argument")
		}
		if err == nil && *id == "" {
			matches, _ := filepath.Glob(filepath.Join(nodeinstall.Base, "*", "registration.json"))
			if len(matches) == 1 {
				*id = filepath.Base(filepath.Dir(matches[0]))
			} else {
				err = errors.New("specify -node with the installed node ID")
			}
		}
		if err == nil {
			err = nodeinstall.Upgrade(context.Background(), *id, args[1], *digest)
		}
	} else if (len(args) == 5 || len(args) == 6) && args[0] == "upgrade-worker" {
		upgrade := nodepolicy.Upgrade{ID: args[2], Version: args[3], Digest: args[4]}
		if len(args) == 6 {
			upgrade.Repository = args[5]
		}
		err = nodeinstall.UpgradeWorker(args[1], upgrade)
	} else if len(args) > 0 && args[0] == "install" {
		flags := flag.NewFlagSet("install", flag.ContinueOnError)
		timeout := flags.Duration("timeout", 0, "optional installation deadline")
		err = flags.Parse(args[1:])
		if err == nil && (*timeout < 0 || flags.NArg() != 0) {
			err = errors.New("invalid installation arguments")
		}
		if err == nil {
			ctx := context.Background()
			if *timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, *timeout)
				defer cancel()
			}
			err = nodeinstall.Install(ctx, os.Stdin)
		}
	} else if len(args) == 2 && args[0] == "rollback-master" {
		err = nodeinstall.RollbackMaster(context.Background(), args[1])
	} else if len(args) > 0 && args[0] == "run" {
		err = runNode(args[1:])
	} else if len(args) > 0 && args[0] == "exit" {
		err = exitnode.Run(args[1:])
	} else {
		err = relay.Run(args)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		log.Fatal(err)
	}
}

func runNode(args []string) error {
	flags := flag.NewFlagSet("node run", flag.ContinueOnError)
	path := flags.String("config", "", "private node registration file")
	interval := flags.Duration("interval", 15*time.Second, "policy polling interval")
	err := flags.Parse(args)
	if err != nil {
		return err
	}
	if *interval <= 0 {
		return errors.New("invalid policy interval")
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var registration nodes.Registration
	err = json.Unmarshal(raw, &registration)
	if err != nil {
		return err
	}
	err = registration.Validate()
	if err != nil {
		return err
	}
	if registration.StateDir == "" {
		return errors.New("node registration has no state directory")
	}
	endpoint, _ := url.Parse(registration.PolicyURL)
	key, _ := hex.DecodeString(registration.PublicKey)
	source := nodepolicy.Source{URL: endpoint, Token: registration.Token, Node: registration.ID, Dir: registration.StateDir, Key: ed25519.PublicKey(key), RelayPort: registration.GatewayPort}
	// Do not migrate transport while the first capable release can still roll back.
	source.MTLSCapabilityReady = func() bool {
		_, err := os.Stat(filepath.Join(filepath.Dir(*path), "release-pending.json"))
		if errors.Is(err, os.ErrNotExist) {
			return true
		}
		if err != nil {
			return false
		}
		saved, err := nodepolicy.ReadVerified(filepath.Join(registration.StateDir, "node-active.json"), registration.ID, ed25519.PublicKey(key))
		return err == nil && saved.OptionalLinks
	}
	source.SoftwareVersion = version
	source.UpgradeRepository = registration.UpgradeRepository
	source.UpgradeStatus = func() string { return nodeinstall.UpgradeStatus(registration) }
	source.ScheduleUpgrade = func(ctx context.Context, upgrade nodepolicy.Upgrade) error {
		return nodeinstall.ScheduleUpgrade(ctx, registration, version, upgrade)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if registration.ExitHost == "" {
		return relay.RunNode(ctx, source, registration.Ports(), *interval, nil)
	}
	engineCtx, stopEngines := context.WithCancel(ctx)
	executable, err := os.Executable()
	if err != nil {
		stopEngines()
		return err
	}
	runtime := exitnode.NewManaged(registration, nodeinstall.AssetDirectory(*path, executable), stopEngines)
	err = relay.RunNode(engineCtx, source, registration.Ports(), *interval, runtime)
	return errors.Join(err, runtime.Close())
}

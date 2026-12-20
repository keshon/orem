// Command node runs OREM traffic node capabilities.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/exitnode"
	"github.com/keshon/orem/apps/internal/nodeinstall"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/nodes"
	"github.com/keshon/orem/apps/internal/relay"
)

func main() {
	args := os.Args[1:]
	var err error
	if len(args) > 0 && args[0] == "install" {
		err = nodeinstall.Install(context.Background(), os.Stdin)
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
	err = relay.RunNode(engineCtx, source, registration.Ports(), *interval, runtime.Apply)
	return errors.Join(err, runtime.Close())
}

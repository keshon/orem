package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func main() {
	err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) >= 2 && args[0] == "host" {
		return hostCommand(args[1], args[2:])
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	return hostCommand(root, args)
}

func backupCommand(action, source, destination string) error {
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return errors.New("read the backup passphrase from standard input")
	}
	passphrase := strings.TrimSuffix(scanner.Text(), "\r")
	if action == "backup" {
		return controller.Backup(source, destination, passphrase)
	}
	return controller.Restore(source, destination, passphrase)
}

func subscriptionFeed(root string) error {
	stack, err := stackstate.Read(root)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return errors.New("subscription not found")
	}
	links, err := profiles.Feed(stack.Catalog, stack.Accounts, scanner.Text())
	if err != nil {
		return err
	}
	appearance, err := profiles.ReadAppearance(root)
	if err != nil {
		return err
	}
	appearance.Apply(stack.Catalog, links)
	fmt.Print(profiles.Links(links))
	return nil
}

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
	if len(args) > 0 && args[0] == "node" {
		return nodeCommand(args[1:])
	}
	if len(args) < 2 {
		return errors.New("expected catalog or registry operation")
	}
	if args[0] == "backup" || args[0] == "restore" {
		if len(args) != 3 {
			return errors.New("expected backup source and destination")
		}
		scanner := bufio.NewScanner(os.Stdin)
		if !scanner.Scan() {
			return errors.New("read the backup passphrase from standard input")
		}
		passphrase := strings.TrimSuffix(scanner.Text(), "\r")
		if args[0] == "backup" {
			return controller.Backup(args[1], args[2], passphrase)
		}
		return controller.Restore(args[1], args[2], passphrase)
	}
	if args[0] == "transaction" {
		if len(args) < 4 {
			return errors.New("expected controller root and operation")
		}
		var output string
		var err error
		switch args[2] {
		case "user":
			if len(args) < 5 {
				return errors.New("expected account name")
			}
			output, err = controller.User(args[1], args[3], args[4], args[5:])
		case "route":
			output, err = controller.Route(args[1], args[3], args[4:])
		default:
			return errors.New("unknown controller operation")
		}
		if err == nil {
			fmt.Print(output)
		}
		return err
	}
	if args[0] == "prepare-accounts" {
		return stackstate.PrepareAccounts(args[1])
	}
	if args[0] == "validate-accounts" {
		_, err := stackstate.LoadAccounts(args[1])
		return err
	}
	c, err := stackstate.LoadCatalog(args[1], os.Getenv("NAIVE_DOMAIN"), os.Getenv("RELAY_ADDRESS"), os.Getenv("TRAEFIK_MODE"))
	if err != nil {
		return err
	}
	if args[0] == "check-catalog" {
		return nil
	}
	if args[0] == "topology" {
		fmt.Print(c.Topology())
		return nil
	}
	if len(args) < 3 {
		return errors.New("expected user registry path")
	}
	accounts, err := stackstate.LoadAccounts(args[2])
	if err != nil {
		return err
	}
	if args[0] == "change-route" {
		if len(args) < 4 {
			return errors.New("expected route operation")
		}
		candidate, err := c.Change(accounts, args[3], args[4:])
		if err != nil {
			return err
		}
		fmt.Print(candidate)
		return nil
	}
	if args[0] == "change" {
		if len(args) < 5 {
			return errors.New("expected account operation and name")
		}
		next, err := stackstate.ChangeAccounts(accounts, c, args[3], args[4], args[5:], os.Getenv("ROUTE_ACCESS") == "on")
		if err != nil {
			return err
		}
		raw := stackstate.Registry(next)
		_, err = stackstate.ParseAccounts(raw)
		if err != nil {
			return err
		}
		fmt.Print(raw)
		return nil
	}
	if args[0] == "list" {
		fmt.Println("USER")
		for _, a := range accounts {
			fmt.Println(a.Name)
		}
		return nil
	}
	if args[0] == "details" {
		kind := "direct"
		if _, ok := c.Route("relay"); ok {
			kind = "relay"
		}
		includeRoutes := len(args) == 4 && args[3] == "--routes"
		if includeRoutes {
			fmt.Println(kind + ":" + os.Getenv("ROUTE_ACCESS"))
		} else {
			fmt.Println(kind)
		}
		for _, a := range accounts {
			status := "disabled"
			if a.Enabled() {
				status = "enabled"
			}
			fmt.Printf("%s:%s:%s", a.Name, status, a.Created)
			if includeRoutes {
				fmt.Print(":", a.Routes)
			}
			fmt.Println()
		}
		return nil
	}
	if args[0] == "export" {
		return profiles.Export("clients", c, accounts)
	}
	if args[0] == "feed" {
		scanner := bufio.NewScanner(os.Stdin)
		if !scanner.Scan() {
			return errors.New("subscription not found")
		}
		links, err := profiles.Feed(c, accounts, scanner.Text())
		if err != nil {
			return err
		}
		fmt.Print(profiles.Links(links))
		return nil
	}
	if len(args) < 4 {
		return errors.New("expected account name")
	}
	account, err := stackstate.FindAccount(accounts, args[3])
	if err != nil {
		return err
	}
	if args[0] == "grants" {
		if account.Routes == "" {
			fmt.Println("--all")
		} else {
			fmt.Println(account.Routes)
		}
		return nil
	}
	if args[0] == "subscription" {
		if !account.Enabled() {
			return errors.New("User is disabled: " + account.Name)
		}
		if account.Token == "" {
			return errors.New("subscription not found")
		}
		fmt.Printf("https://%s/subscriptions/%s\n", c.Host, account.Token)
		return nil
	}
	id := ""
	if len(args) == 5 {
		id = args[4]
	}
	links, err := profiles.ForAccount(c, account, id)
	if err != nil {
		return err
	}
	for _, link := range links {
		switch args[0] {
		case "available":
			if link.Protocol == stackstate.Naive {
				fmt.Println(link.Route)
			}
		case "link":
			fmt.Println(link.Link)
		default:
			return errors.New("unknown profile operation")
		}
	}
	return nil
}

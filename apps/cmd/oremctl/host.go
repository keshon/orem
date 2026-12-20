package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/deployment"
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
	if action == "prepare-pki" && len(args) == 0 {
		return deployment.PreparePKI(root)
	}
	if err := deployment.LoadSettings(root, action); err != nil {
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
		return deployment.Run(root, action)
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

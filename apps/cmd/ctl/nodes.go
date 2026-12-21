package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"regexp"
	"strconv"
	"time"
)

var nodeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
var routeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var endpoint = regexp.MustCompile(`^[0-9a-zA-Z.:\[\]-]+$`)
var relayEndpoint = regexp.MustCompile(`^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$`)
var revisionID = regexp.MustCompile(`^[a-f0-9]{64}$`)

func nodeCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("expected node operation")
	}
	action := args[0]
	args = args[1:]
	path := "setup"
	var body any
	switch action {
	case "list":
		if len(args) != 0 {
			return errors.New("unexpected node arguments")
		}
	case "remove-route":
		if len(args) != 1 || !routeID.MatchString(args[0]) {
			return errors.New("invalid route ID")
		}
		path = "setup/routes"
		body = struct {
			Action string `json:"action"`
			ID     string `json:"id"`
		}{"remove", args[0]}
	case "register-relay", "upstream":
		if len(args) != 3 || !nodeID.MatchString(args[0]) || !endpoint.MatchString(args[1]) || !endpoint.MatchString(args[2]) {
			return errors.New("invalid node or endpoint")
		}
		path = "setup/relays/" + args[0]
		if action == "register-relay" {
			body = map[string]string{"route": args[1], "upstream": args[2]}
		} else {
			path += "/upstream"
			body = map[string]string{"expected": args[1], "upstream": args[2]}
		}
	case "review", "apply", "replace-key", "prepare-identity":
		if len(args) < 2 || len(args) > 5 || !relayEndpoint.MatchString(args[0]) || !nodeID.MatchString(args[1]) {
			return errors.New("invalid reconnect arguments")
		}
		port := 0
		var err error
		if len(args) > 2 {
			port, err = strconv.Atoi(args[2])
			if err != nil || port < 0 || port > 65535 {
				return errors.New("invalid transit port")
			}
		}
		revision, route := "", ""
		if action == "review" {
			action = "preview"
		} else {
			if len(args) < 4 || !revisionID.MatchString(args[3]) {
				return errors.New("invalid reviewed revision")
			}
			revision = args[3]
		}
		if action == "replace-key" || action == "prepare-identity" {
			if len(args) != 5 || !routeID.MatchString(args[4]) {
				return errors.New("invalid route ID")
			}
			route = args[4]
			if action == "replace-key" {
				action = "replace"
			}
		}
		path = "setup/reconnect/" + action
		body = map[string]any{"hop": args[0], "exitId": args[1], "transitPort": port, "revision": revision, "route": route}
	default:
		return errors.New("unknown node operation")
	}
	// The local controller owns node operations and their policy journals.
	return requestNode(path, body)
}

func requestNode(path string, body any) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	base := "http://127.0.0.1:8090/"
	response, err := client.Post(base+"session", "application/json", bytes.NewBufferString("{}"))
	if err != nil {
		return fmt.Errorf("local panel controller unavailable: %w", err)
	}
	response.Body.Close()
	if response.StatusCode >= 300 {
		return fmt.Errorf("local panel session: %s", response.Status)
	}
	client.Timeout = 90 * time.Second
	if body == nil {
		response, err = client.Get(base + path)
	} else {
		raw, marshalErr := json.Marshal(body)
		if marshalErr != nil {
			return marshalErr
		}
		response, err = client.Post(base+path, "application/json", bytes.NewReader(raw))
	}
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, err = io.Copy(os.Stdout, response.Body)
	if err != nil {
		return err
	}
	if response.StatusCode >= 300 {
		return fmt.Errorf("node operation: %s", response.Status)
	}
	return nil
}

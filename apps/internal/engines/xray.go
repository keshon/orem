package engines

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"slices"
)

// Xray owns the users of a dedicated Xray inbound. Its API must be private.
type Xray struct {
	Binary   string
	Address  string
	Tag      string
	Protocol string
}

type xrayUser struct {
	Email    string `json:"email"`
	Password string `json:"password,omitempty"`
	ID       string `json:"id,omitempty"`
	Flow     string `json:"flow,omitempty"`
}

func (t Xray) Apply(ctx context.Context, users map[string]string) error {
	current, err := t.currentUsers(ctx)
	if err != nil {
		return err
	}

	for _, login := range slices.Sorted(maps.Keys(current)) {
		if current[login] == users[login] {
			continue
		}
		args := []string{"api", "rmu", "-server=" + t.Address, "-tag=" + t.Tag, "--", login}
		err := exec.CommandContext(ctx, t.Binary, args...).Run()
		if err != nil {
			return errors.New("removing user from xray inbound")
		}
		delete(current, login)
	}
	for _, login := range slices.Sorted(maps.Keys(users)) {
		if current[login] == users[login] {
			continue
		}
		user := xrayUser{Email: login, Password: users[login]}
		if t.Protocol == "vless" {
			user.ID, user.Flow, user.Password = users[login], "xtls-rprx-vision", ""
		}
		err = t.add(ctx, user)
		if err != nil {
			return err
		}
	}
	// The upstream CLI's human-readable response is not a protocol contract.
	// Confirm the actual inbound state through the JSON listing API instead.
	confirmed, err := t.currentUsers(ctx)
	if err != nil {
		return err
	}
	if !maps.Equal(confirmed, users) {
		return errors.New("xray inbound users did not reach the requested state")
	}
	return nil
}

func (t Xray) currentUsers(ctx context.Context) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, t.Binary, "api", "inbounduser", "-server="+t.Address, "-tag="+t.Tag)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("listing xray inbound users: %w", err)
	}

	var response struct {
		Users []struct {
			Email   string `json:"email"`
			Account struct {
				Password string `json:"password,omitempty"`
				ID       string `json:"id,omitempty"`
				Flow     string `json:"flow,omitempty"`
			} `json:"account"`
		} `json:"users"`
	}
	err = json.Unmarshal(output, &response)
	if err != nil {
		return nil, errors.New("decoding xray inbound users")
	}
	current := make(map[string]string, len(response.Users))
	for _, user := range response.Users {
		secret := user.Account.Password
		if t.Protocol == "vless" {
			secret = user.Account.ID
		}
		if user.Email == "" || secret == "" {
			return nil, errors.New("unexpected xray inbound user")
		}
		current[user.Email] = secret
	}
	return current, nil
}

func (t Xray) add(ctx context.Context, user xrayUser) error {
	request := struct {
		Inbounds []xrayInbound `json:"inbounds"`
	}{Inbounds: []xrayInbound{{Tag: t.Tag, Protocol: t.Protocol, Port: 1, Settings: xraySettings{Clients: []xrayUser{user}}}}}
	if t.Protocol == "vless" {
		request.Inbounds[0].Settings.Decryption = "none"
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, t.Binary, "api", "adu", "-server="+t.Address, "stdin:")
	cmd.Stdin = bytes.NewReader(payload)
	err = cmd.Run()
	if err != nil {
		return errors.New("adding user to xray inbound")
	}
	return nil
}

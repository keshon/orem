// Package wireguard reconciles a dedicated WireGuard interface using the kernel tools.
package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

const Interface = "orem0"
const MTU = 1360

var Pool = netip.MustParsePrefix("10.247.0.0/16")

type Device struct {
	owner     string
	key       string
	PublicKey string
}

func ValidKey(key string) bool {
	raw, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == key && key != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
}

func Open(ctx context.Context, dir, node string) (*Device, error) {
	path := filepath.Join(dir, "wireguard.key")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err := command(ctx, "", "wg", "genkey")
		if err != nil {
			return nil, err
		}
		raw = []byte(strings.TrimSpace(key) + "\n")
		err = nodepolicy.WritePrivate(path, raw)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key := strings.TrimSpace(string(raw))
	if !ValidKey(key) {
		return nil, errors.New("invalid saved WireGuard identity")
	}
	public, err := command(ctx, key+"\n", "wg", "pubkey")
	if err != nil || !ValidKey(strings.TrimSpace(public)) {
		return nil, errors.New("could not derive WireGuard public key")
	}
	return &Device{owner: "orem:" + node, key: key, PublicKey: strings.TrimSpace(public)}, nil
}

// ValidPort permits the standard HTTPS UDP port alongside unprivileged ports.
func ValidPort(port uint16) bool {
	return port == 443 || port >= 1024
}

func Validate(config nodepolicy.LinkConfig) error {
	if !Pool.Contains(config.Address) || !ValidPort(config.Port) {
		return errors.New("invalid private link address or port")
	}
	addresses := map[netip.Addr]bool{config.Address: true}
	keys := make(map[string]bool)
	nodes := make(map[string]bool)
	for _, peer := range config.Peers {
		if peer.Node == "" || nodes[peer.Node] || !Pool.Contains(peer.Address) || addresses[peer.Address] || !peer.Endpoint.IsValid() || !ValidPort(peer.Endpoint.Port()) || !peer.Endpoint.Addr().Is4() || Pool.Contains(peer.Endpoint.Addr()) || !ValidKey(peer.PublicKey) || keys[peer.PublicKey] {
			return errors.New("invalid or duplicate private link peer")
		}
		addresses[peer.Address], keys[peer.PublicKey], nodes[peer.Node] = true, true, true
	}
	return nil
}

// Apply changes only the interface owned by this enrollment. Existing peers
// keep their keys and sessions when an unrelated route adds a peer.
func (d *Device) Apply(ctx context.Context, config nodepolicy.LinkConfig) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := Validate(config)
	if err != nil {
		return err
	}
	raw, err := command(ctx, "", "ip", "-j", "link", "show")
	if err != nil {
		return err
	}
	var devices []struct {
		Name  string `json:"ifname"`
		Alias string `json:"ifalias"`
	}
	err = json.Unmarshal([]byte(raw), &devices)
	if err != nil {
		return err
	}
	found := false
	for _, device := range devices {
		if device.Name != Interface {
			continue
		}
		if device.Alias != d.owner {
			return errors.New("private link interface belongs to another installation")
		}
		found = true
	}
	if !found {
		_, err = command(ctx, "", "ip", "link", "add", Interface, "type", "wireguard")
		if err != nil {
			return err
		}
		_, err = command(ctx, "", "ip", "link", "set", "dev", Interface, "alias", d.owner)
		if err != nil {
			_, _ = command(ctx, "", "ip", "link", "delete", Interface)
			return err
		}
	}
	// Refuse to replace an existing route owned by another interface.
	raw, err = command(ctx, "", "ip", "-j", "route", "show")
	if err != nil {
		return err
	}
	var routes []struct {
		Destination string `json:"dst"`
		Device      string `json:"dev"`
	}
	err = json.Unmarshal([]byte(raw), &routes)
	if err != nil {
		return err
	}
	for _, route := range routes {
		if route.Device == Interface || route.Destination == "default" {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			address, err := netip.ParseAddr(route.Destination)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		if prefix.Contains(config.Address) || (prefix.Addr().Is4() && Pool.Contains(prefix.Addr())) {
			return fmt.Errorf("private link address pool overlaps route %s", route.Destination)
		}
	}
	raw, err = command(ctx, "", "ip", "-j", "addr", "show", "dev", Interface)
	if err != nil {
		return err
	}
	var addresses []struct {
		Info []struct {
			Local  string `json:"local"`
			Family string `json:"family"`
		} `json:"addr_info"`
	}
	err = json.Unmarshal([]byte(raw), &addresses)
	if err != nil {
		return err
	}
	for _, device := range addresses {
		for _, address := range device.Info {
			if address.Family == "inet" && address.Local != config.Address.String() {
				return errors.New("private interface address differs from registration")
			}
		}
	}
	_, err = command(ctx, "", "ip", "addr", "replace", config.Address.String()+"/16", "dev", Interface)
	if err != nil {
		return err
	}
	_, err = command(ctx, "", "ip", "link", "set", "dev", Interface, "mtu", fmt.Sprint(MTU), "up")
	if err != nil {
		return err
	}
	var data strings.Builder
	fmt.Fprintf(&data, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", d.key, config.Port)
	for _, peer := range config.Peers {
		fmt.Fprintf(&data, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s\nPersistentKeepalive = 25\n", peer.PublicKey, peer.Address, peer.Endpoint)
	}
	_, err = command(ctx, data.String(), "wg", "syncconf", Interface, "/dev/stdin")
	return err
}

// Remove retires only this enrollment's interface when no UDP path needs it.
func (d *Device) Remove(ctx context.Context) error {
	raw, err := command(ctx, "", "ip", "-j", "link", "show")
	if err != nil {
		return err
	}
	var devices []struct {
		Name  string `json:"ifname"`
		Alias string `json:"ifalias"`
	}
	err = json.Unmarshal([]byte(raw), &devices)
	if err != nil {
		return err
	}
	for _, device := range devices {
		if device.Name != Interface {
			continue
		}
		if device.Alias != d.owner {
			return errors.New("private link interface belongs to another installation")
		}
		_, err = command(ctx, "", "ip", "link", "delete", Interface)
		return err
	}
	return nil
}

func command(ctx context.Context, input, executable string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdin = strings.NewReader(input)
	raw, err := cmd.Output()
	if err != nil {
		// Never include WireGuard configuration or key material in diagnostics.
		return "", fmt.Errorf("%s %s: %w", executable, args[0], err)
	}
	return string(raw), nil
}

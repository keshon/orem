package stackstate

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// DisabledProtocols is zero for the historical all-enabled configuration.
type DisabledProtocols uint8

const (
	disableReality DisabledProtocols = 1 << iota
	disableTrojan
	disableHysteria
)

func (d DisabledProtocols) Enabled(protocol Protocol) bool {
	switch protocol {
	case VLESS:
		return d&disableReality == 0
	case Trojan:
		return d&disableTrojan == 0
	case Hysteria2:
		return d&disableHysteria == 0
	default:
		return true
	}
}

func (d DisabledProtocols) List() []Protocol {
	disabled := []Protocol{}
	for _, protocol := range []Protocol{VLESS, Trojan, Hysteria2} {
		if !d.Enabled(protocol) {
			disabled = append(disabled, protocol)
		}
	}
	return disabled
}

func ParseDisabledProtocols(value string) (DisabledProtocols, error) {
	var disabled DisabledProtocols
	if value == "none" {
		return disabled, nil
	}
	for _, name := range strings.Split(value, ",") {
		var flag DisabledProtocols
		switch Protocol(name) {
		case VLESS:
			flag = disableReality
		case Trojan:
			flag = disableTrojan
		case Hysteria2:
			flag = disableHysteria
		default:
			return 0, errors.New("invalid disabled protocol")
		}
		if disabled&flag != 0 {
			return 0, errors.New("duplicate disabled protocol")
		}
		disabled |= flag
	}
	return disabled, nil
}

func parseProtocolSwitches(raw string) (DisabledProtocols, error) {
	var disabled DisabledProtocols
	found := false
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "#" || fields[1] != "disabled-protocols" {
			continue
		}
		if found || len(fields) != 3 {
			return 0, errors.New("invalid global protocol configuration")
		}
		var err error
		disabled, err = ParseDisabledProtocols(fields[2])
		if err != nil {
			return 0, err
		}
		found = true
	}
	return disabled, nil
}

func ReadProtocolSwitches(path string) (DisabledProtocols, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return parseProtocolSwitches(string(raw))
}

// ProtocolProfiles holds the verified public ingress parameters of a route.
type ProtocolProfiles struct {
	RealityPort   uint16 `json:"realityPort"`
	TrojanPort    uint16 `json:"trojanPort"`
	HysteriaPort  uint16 `json:"hysteriaPort"`
	RealityPublic string `json:"realityPublic"`
	ShortID       string `json:"shortId"`
}

func ParseProtocolProfiles(value string) (ProtocolProfiles, error) {
	fields := strings.Fields(value)
	if len(fields) != 5 {
		return ProtocolProfiles{}, errors.New("invalid protocol profile parameters")
	}
	var ports [3]uint16
	for i := range ports {
		port, err := strconv.ParseUint(fields[i], 10, 16)
		if err != nil || port < 1024 {
			return ProtocolProfiles{}, errors.New("invalid protocol entry port")
		}
		ports[i] = uint16(port)
	}
	key, keyErr := base64.RawURLEncoding.DecodeString(fields[3])
	short, shortErr := hex.DecodeString(fields[4])
	if keyErr != nil || len(key) != 32 || shortErr != nil || len(short) != 8 || ports[0] == ports[1] {
		return ProtocolProfiles{}, errors.New("invalid REALITY public identity")
	}
	return ProtocolProfiles{RealityPort: ports[0], TrojanPort: ports[1], HysteriaPort: ports[2], RealityPublic: fields[3], ShortID: fields[4]}, nil
}

func (p ProtocolProfiles) String() string {
	return fmt.Sprintf("%d %d %d %s %s", p.RealityPort, p.TrojanPort, p.HysteriaPort, p.RealityPublic, p.ShortID)
}

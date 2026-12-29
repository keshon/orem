package stackstate

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// DisabledProtocols is zero for the historical all-enabled configuration.
type DisabledProtocols uint8

const disableHysteria DisabledProtocols = 1

func (d DisabledProtocols) Enabled(protocol Protocol) bool {
	switch protocol {
	case Hysteria2:
		return d&disableHysteria == 0
	default:
		return true
	}
}

func (d DisabledProtocols) List() []Protocol {
	if !d.Enabled(Hysteria2) {
		return []Protocol{Hysteria2}
	}
	return []Protocol{}
}

func ParseDisabledProtocols(value string) (DisabledProtocols, error) {
	var disabled DisabledProtocols
	if value == "none" {
		return disabled, nil
	}
	for _, name := range strings.Split(value, ",") {
		var flag DisabledProtocols
		switch Protocol(name) {
		case "vless", "trojan":
			// Transition releases persist retired names in the disabled list.
			continue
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
	HysteriaPort uint16 `json:"hysteriaPort"`
}

func ParseProtocolProfiles(value string) (ProtocolProfiles, error) {
	fields := strings.Fields(value)
	if len(fields) == 5 {
		fields = fields[2:3]
	}
	if len(fields) != 1 {
		return ProtocolProfiles{}, errors.New("invalid protocol profile parameters")
	}
	port, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil || port < 1024 {
		return ProtocolProfiles{}, errors.New("invalid protocol entry port")
	}
	return ProtocolProfiles{HysteriaPort: uint16(port)}, nil
}

func (p ProtocolProfiles) String() string {
	return strconv.Itoa(int(p.HysteriaPort))
}

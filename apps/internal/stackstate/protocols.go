package stackstate

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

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

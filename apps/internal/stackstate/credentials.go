package stackstate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

type Protocol string

const (
	Naive     Protocol = "naive+https"
	Hysteria2 Protocol = "hysteria2"
)

type Credential struct {
	Login  string
	Secret string
}

// CredentialFor retains deployed Naive credentials and derives independent route credentials for other engines.
func (a Account) CredentialFor(route Route, protocol Protocol) (Credential, error) {
	if !a.Enabled() || !a.Allows(route) {
		return Credential{}, errors.New("route access denied")
	}
	if protocol == Naive {
		return Credential{Login: a.Login, Secret: a.Password}, nil
	}
	if protocol != Hysteria2 {
		return Credential{}, errors.New("unsupported proxy protocol")
	}
	if !routeID.MatchString(route.ID) {
		return Credential{}, errors.New("invalid route ID")
	}
	key, err := hex.DecodeString(a.Password)
	if err != nil || len(key) != sha256.Size {
		return Credential{}, errors.New("invalid account secret")
	}
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "OREM credential v1\x00%s\x00%s\x00%s", a.Login, route.ID, protocol)
	digest := mac.Sum(nil)
	return Credential{Login: a.Login, Secret: hex.EncodeToString(digest)}, nil
}

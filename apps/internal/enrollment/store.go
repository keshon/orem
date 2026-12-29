package enrollment

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var routePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var tokenPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidRoute(route string) bool {
	return route != "direct" && route != "routes" && routePattern.MatchString(route)
}

const InvitationLifetime = 10 * time.Minute

type Store string

type Invitation struct {
	Route      string    `json:"route"`
	Expires    time.Time `json:"expires"`
	Replaces   string    `json:"replaces,omitempty"`
	Generation string    `json:"generation,omitempty"`
}

type Peer struct {
	Route       string          `json:"route"`
	Key         string          `json:"key"`
	Replacement *keyReplacement `json:"replacement,omitempty"`
}

type keyReplacement struct {
	Generation string    `json:"generation"`
	Expires    time.Time `json:"expires"`
}

func (p Peer) ReplacementPending(now time.Time) bool {
	return p.Replacement != nil && now.Before(p.Replacement.Expires)
}

func (s Store) Invite(route string, now time.Time) (string, error) {
	if !ValidRoute(route) {
		return "", errors.New("invalid relay route")
	}
	_, err := os.Stat(s.peerPath(Address(route)))
	if err == nil {
		return "", errors.New("route already has an enrolled key")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return s.invite(Invitation{Route: route, Expires: now.Add(InvitationLifetime)})
}

// InviteReplacement requires the issuer to serialize peer writes.
func (s Store) InviteReplacement(route string, now time.Time) (string, error) {
	if !ValidRoute(route) {
		return "", errors.New("invalid relay route")
	}
	peer, err := s.Lookup(Address(route))
	if err != nil {
		return "", err
	}
	lease := keyReplacement{Generation: rand.Text(), Expires: now.Add(10 * time.Minute)}
	token, err := s.invite(Invitation{Route: route, Expires: lease.Expires, Replaces: peer.Key, Generation: lease.Generation})
	if err != nil {
		return "", err
	}
	peer.Replacement = &lease
	err = writeRecord(s.peerPath(Address(route)), peer, true)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s Store) invite(invitation Invitation) (string, error) {
	secret := make([]byte, 32)
	_, err := rand.Read(secret)
	if err != nil {
		return "", err
	}
	token := hex.EncodeToString(secret)
	err = publish(s.tokenPath(token), invitation)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s Store) Claim(token string, now time.Time) (Invitation, error) {
	var invite Invitation
	if !tokenPattern.MatchString(token) {
		return invite, errors.New("invalid invitation")
	}
	file := s.tokenPath(token)
	data, err := os.ReadFile(file)
	if err != nil {
		return invite, err
	}
	err = json.Unmarshal(data, &invite)
	if err != nil || !ValidRoute(invite.Route) || !now.Before(invite.Expires) ||
		invite.Replaces != "" && !tokenPattern.MatchString(invite.Replaces) {
		return Invitation{}, errors.New("invalid or expired invitation")
	}
	// Only one request can remove this invitation. A failed issuance needs a fresh token.
	err = os.Remove(file)
	if err != nil {
		return Invitation{}, err
	}
	return invite, nil
}

// Replace requires the issuer to serialize peer writes.
func (s Store) Replace(invite Invitation, publicKey []byte) error {
	if !ValidRoute(invite.Route) {
		return errors.New("invalid relay route")
	}
	address := Address(invite.Route)
	peer, err := s.Lookup(address)
	if err != nil {
		return err
	}
	if peer.Key != invite.Replaces || peer.Key == digest(publicKey) ||
		!peer.ReplacementPending(time.Now()) || peer.Replacement.Generation != invite.Generation {
		return errors.New("relay key changed or replacement invitation is no longer current")
	}
	return writeRecord(s.peerPath(address), Peer{Route: invite.Route, Key: digest(publicKey)}, true)
}

func (s Store) Register(route string, publicKey []byte) error {
	if !ValidRoute(route) {
		return errors.New("invalid relay route")
	}
	return publish(s.peerPath(Address(route)), Peer{Route: route, Key: digest(publicKey)})
}

// Retire removes outstanding invitations and the enrolled identity for a route.
func (s Store) Retire(route string) error {
	if !ValidRoute(route) {
		return errors.New("invalid relay route")
	}
	dir := filepath.Join(string(s), "tokens")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var invite Invitation
		if err := json.Unmarshal(data, &invite); err != nil {
			return err
		}
		if invite.Route == route {
			if err := removeRecord(path); err != nil {
				return err
			}
		}
	}
	return removeRecord(s.peerPath(Address(route)))
}

func removeRecord(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (s Store) Lookup(address netip.Addr) (Peer, error) {
	var peer Peer
	if !address.Is6() || address.Is4In6() {
		return peer, errors.New("invalid enrolled peer address")
	}
	data, err := os.ReadFile(s.peerPath(address))
	if err != nil {
		return peer, err
	}
	err = json.Unmarshal(data, &peer)
	if err != nil || !ValidRoute(peer.Route) || Address(peer.Route) != address || !tokenPattern.MatchString(peer.Key) {
		return Peer{}, errors.New("invalid enrolled peer")
	}
	return peer, nil
}

func (s Store) Peers() ([]Peer, error) {
	entries, err := os.ReadDir(filepath.Join(string(s), "peers"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var peers []Peer
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(name)
		if err != nil || len(raw) != 16 {
			return nil, errors.New("invalid enrolled peer filename")
		}
		peer, err := s.Lookup(netip.AddrFrom16([16]byte(raw)))
		if err != nil {
			return nil, err
		}
		peers = append(peers, peer)
	}
	return peers, nil
}

func (s Store) Check(route string, publicKey []byte) bool {
	if !ValidRoute(route) {
		return false
	}
	peer, err := s.Lookup(Address(route))
	return err == nil && peer.Route == route && peer.Key == digest(publicKey)
}

func Address(route string) netip.Addr {
	sum := sha256.Sum256([]byte("naive-route:" + route))
	var address [16]byte
	copy(address[:], sum[:])
	address[0] = 0xfd
	return netip.AddrFrom16(address)
}

func (s Store) tokenPath(token string) string {
	return filepath.Join(string(s), "tokens", digest([]byte(token))+".json")
}

func (s Store) peerPath(address netip.Addr) string {
	key := address.As16()
	return filepath.Join(string(s), "peers", hex.EncodeToString(key[:])+".json")
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func publish(path string, value any) error {
	return writeRecord(path, value, false)
}

func writeRecord(path string, value any, replace bool) error {
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".publish-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(value)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		return os.Rename(file.Name(), path)
	}
	return os.Link(file.Name(), path)
}

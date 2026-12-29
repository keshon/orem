// Package nodepolicy authenticates and installs a node's local access registry.
package nodepolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

const MaxSnapshot = 4 << 20

var nodeName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type Snapshot struct {
	Node         string       `json:"node"`
	Version      uint64       `json:"version"`
	Registry     string       `json:"registry"`
	RelayControl string       `json:"relayControl,omitempty"`
	TCPPeers     []netip.Addr `json:"tcpPeers,omitempty"`
	RelayRoutes  []string     `json:"relayRoutes,omitempty"`
	Relay        *RelayConfig `json:"relay,omitempty"`
	Links        *LinkConfig  `json:"links,omitempty"`
	Forwards     []Forward    `json:"forwards,omitempty"`
	Engines      []Engine     `json:"engines,omitempty"`
	// OptionalLinks permits restoring TCP resources without a WireGuard interface.
	OptionalLinks bool     `json:"streams,omitempty"`
	Upgrade       *Upgrade `json:"upgrade,omitempty"`
}

// RelayConfig is applied only by an entry enrolled for Route.
type RelayConfig struct {
	Route     string              `json:"route"`
	Upstream  string              `json:"upstream"`
	Address   string              `json:"address,omitempty"`
	Prepare   *RelayIdentityPlan  `json:"prepare,omitempty"`
	Listener  *RelayListenerPlan  `json:"listener,omitempty"`
	Listeners []RelayListenerPlan `json:"listeners,omitempty"`
}

// ListenerPlans reads both generations of the policy format.
func (c RelayConfig) ListenerPlans() []RelayListenerPlan {
	if c.Listener == nil {
		return c.Listeners
	}
	return append([]RelayListenerPlan{*c.Listener}, c.Listeners...)
}

// RelayListenerPlan provisions a distinct entry and identity on an available port.
type RelayListenerPlan struct {
	Route           string            `json:"route"`
	Port            uint16            `json:"port"`
	Identity        RelayIdentityPlan `json:"identity"`
	ForwardTo       string            `json:"forwardTo,omitempty"`
	Bind            string            `json:"bind,omitempty"`
	LegacyForwardTo string            `json:"legacyForwardTo,omitempty"`
	MTLS            bool              `json:"streams,omitempty"`
	Peer            netip.Addr        `json:"peer,omitempty"`
	PrivatePeer     netip.Addr        `json:"privatePeer,omitempty"`
}

// LinkConfig describes the private address and adjacent authenticated peers of a node.
type LinkConfig struct {
	Address netip.Addr `json:"address"`
	Port    uint16     `json:"port"`
	Peers   []LinkPeer `json:"peers,omitempty"`
}

type LinkPeer struct {
	Node      string         `json:"node"`
	Address   netip.Addr     `json:"address"`
	Endpoint  netip.AddrPort `json:"endpoint"`
	PublicKey string         `json:"publicKey"`
}

func EqualLinks(a, b *LinkConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Address == b.Address && a.Port == b.Port && slices.Equal(a.Peers, b.Peers)
}

type RelayIdentityPlan struct {
	ID           string `json:"id"`
	URL          string `json:"url"`
	Token        string `json:"token"`
	TokenExpires int64  `json:"tokenExpires,omitempty"`
	Gateway      string `json:"gateway"`
	ServerName   string `json:"serverName"`
}

type signedSnapshot struct {
	Payload   json.RawMessage `json:"payload"`
	Signature []byte          `json:"signature"`
}

// Update requires the caller to serialize publication for a node.
func Update(path, node string, registry []byte, key ed25519.PrivateKey) ([]byte, uint64, error) {
	return UpdateSnapshot(path, Snapshot{Node: node, Registry: string(registry)}, key)
}

func UpdateSnapshot(path string, snapshot Snapshot, key ed25519.PrivateKey) ([]byte, uint64, error) {
	return updateSnapshot(path, snapshot, key, 0, "")
}

// RecoverSnapshot republishes an explicitly restored controller's desired state
// above the enrolled node's authenticated high-water mark.
func RecoverSnapshot(path string, snapshot Snapshot, key ed25519.PrivateKey, floor uint64, digest string) ([]byte, uint64, error) {
	decoded, err := hex.DecodeString(digest)
	if floor == 0 || err != nil || len(decoded) != sha256.Size {
		return nil, 0, errors.New("invalid node recovery high-water mark")
	}
	return updateSnapshot(path, snapshot, key, floor, digest)
}

func updateSnapshot(path string, snapshot Snapshot, key ed25519.PrivateKey, floor uint64, digest string) ([]byte, uint64, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, 0, errors.New("invalid policy signing key")
	}
	snapshot.Version = 1
	candidate, err := sign(snapshot, key)
	if err != nil {
		return nil, 0, err
	}
	public := key.Public().(ed25519.PublicKey)
	next, err := verify(candidate, snapshot.Node, public)
	if err != nil {
		return nil, 0, err
	}

	previous, err := os.ReadFile(path)
	if err == nil {
		current, err := verify(previous, snapshot.Node, public)
		if err != nil {
			return nil, 0, err
		}
		if samePolicy(current, next) && (current.Version > floor || current.Version == floor && Digest(previous) == digest) {
			return previous, current.Version, nil
		}
		floor = max(floor, current.Version)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	if floor == ^uint64(0) {
		return nil, 0, errors.New("policy version exhausted")
	}
	next.Version = floor + 1
	candidate, err = sign(next, key)
	if err != nil {
		return nil, 0, err
	}
	err = WritePrivate(path, candidate)
	if err != nil {
		return nil, 0, err
	}
	return candidate, next.Version, nil
}

func Digest(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func Sign(node string, version uint64, registry []byte, key ed25519.PrivateKey) ([]byte, error) {
	return sign(Snapshot{Node: node, Version: version, Registry: string(registry)}, key)
}

func sign(snapshot Snapshot, key ed25519.PrivateKey) ([]byte, error) {
	if !nodeName.MatchString(snapshot.Node) || snapshot.Version == 0 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid policy node, version, registry or signing key")
	}
	if len(snapshot.Registry) > MaxSnapshot/2 {
		return nil, errors.New("registry exceeds policy size limit")
	}
	// Subscription tokens grant feed access and belong only on the master.
	lines := strings.Split(snapshot.Registry, "\n")
	for i, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) >= 6 {
			fields[5] = ""
			lines[i] = strings.Join(fields, ":")
		}
	}
	snapshot.Registry = strings.Join(lines, "\n")
	payload, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedSnapshot{Payload: payload, Signature: ed25519.Sign(key, signedBytes(payload))})
}

func samePolicy(a, b Snapshot) bool {
	sameRelay := equalRelayConfig(a.Relay, b.Relay)
	return a.OptionalLinks == b.OptionalLinks && slices.Equal(a.TCPPeers, b.TCPPeers) && equalOption(a.Upgrade, b.Upgrade) && sameRelay && slices.Equal(a.Forwards, b.Forwards) && slices.Equal(a.Engines, b.Engines) && EqualLinks(a.Links, b.Links) && a.Registry == b.Registry && a.RelayControl == b.RelayControl && slices.Equal(a.RelayRoutes, b.RelayRoutes)
}

func equalRelayConfig(a, b *RelayConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Route != b.Route || a.Upstream != b.Upstream || a.Address != b.Address {
		return false
	}
	return equalOption(a.Prepare, b.Prepare) && equalOption(a.Listener, b.Listener) &&
		slices.Equal(a.Listeners, b.Listeners)
}

func equalOption[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// InstalledPolicy pins the identity and publication mode of a local policy reader.
type InstalledPolicy struct {
	Dir     string
	Node    string
	Key     ed25519.PublicKey
	Unified bool
}

func LoadInstalledPolicy(dir, node, key, keyFile string, unified bool) (InstalledPolicy, error) {
	if dir == "" && node == "" && key == "" && keyFile == "" && !unified {
		return InstalledPolicy{}, nil
	}
	if dir == "" || !nodeName.MatchString(node) || (key == "") == (keyFile == "") {
		return InstalledPolicy{}, errors.New("installed policy requires a state directory, node ID and public key")
	}
	if keyFile != "" {
		raw, err := os.ReadFile(keyFile)
		if err != nil {
			return InstalledPolicy{}, err
		}
		key = strings.TrimSpace(string(raw))
	}
	public, err := hex.DecodeString(key)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return InstalledPolicy{}, errors.New("invalid installed policy public key")
	}
	return InstalledPolicy{Dir: dir, Node: node, Key: ed25519.PublicKey(public), Unified: unified}, nil
}

// Read verifies the committed policy on every access. The mode is pinned at startup.
func (p InstalledPolicy) Read() (Snapshot, error) {
	name := "node-policy.json"
	if p.Unified {
		name = "node-active.json"
	}
	return ReadVerified(filepath.Join(p.Dir, name), p.Node, p.Key)
}

func verify(data []byte, node string, key ed25519.PublicKey) (Snapshot, error) {
	var snapshot Snapshot
	var signed signedSnapshot
	if len(data) > MaxSnapshot || len(key) != ed25519.PublicKeySize {
		return snapshot, errors.New("invalid policy size or public key")
	}
	err := json.Unmarshal(data, &signed)
	if err != nil {
		return snapshot, err
	}
	if !ed25519.Verify(key, signedBytes(signed.Payload), signed.Signature) {
		return snapshot, errors.New("invalid policy signature")
	}
	err = json.Unmarshal(signed.Payload, &snapshot)
	if err != nil || snapshot.Node != node || snapshot.Version == 0 || snapshot.Upgrade != nil && !snapshot.Upgrade.Valid() {
		return Snapshot{}, errors.New("invalid policy snapshot or node")
	}
	return snapshot, nil
}

func signedBytes(payload []byte) []byte {
	return append([]byte("naive-proxy node policy v1\x00"), payload...)
}

// ReadVerified opens a saved snapshot without changing the node's high-water mark.
func ReadVerified(path, node string, key ed25519.PublicKey) (Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	return verify(data, node, key)
}

// Restore finishes a previously interrupted apply before contacting the master.
func Restore(dir, node string, key ed25519.PublicKey) (Snapshot, error) {
	data, err := os.ReadFile(filepath.Join(dir, "node-policy.json"))
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	return Apply(dir, node, key, data)
}

// Apply uses the signed snapshot as the high-water mark. After a partial write,
// retrying the same version finishes installing the registry.
func Apply(dir, node string, key ed25519.PublicKey, data []byte) (Snapshot, error) {
	next, err := stage(dir, node, key, data)
	if err != nil {
		return Snapshot{}, err
	}
	err = WriteRegistry(dir, next)
	return next, err
}

// stage persists the signed high-water mark without publishing access rules.
func stage(dir, node string, key ed25519.PublicKey, data []byte) (Snapshot, error) {
	next, err := verify(data, node, key)
	if err != nil {
		return Snapshot{}, err
	}
	savedPath := filepath.Join(dir, "node-policy.json")
	saved, err := os.ReadFile(savedPath)
	switch {
	case err == nil:
		current, err := verify(saved, node, key)
		if err != nil {
			return Snapshot{}, fmt.Errorf("verify saved policy: %w", err)
		}
		if next.Version < current.Version {
			return Snapshot{}, errors.New("policy version moved backwards")
		}
		if next.Version == current.Version && !samePolicy(next, current) {
			return Snapshot{}, errors.New("conflicting payload for policy version")
		}
	case !errors.Is(err, os.ErrNotExist):
		return Snapshot{}, err
	}
	if !bytes.Equal(saved, data) {
		err = WritePrivate(savedPath, data)
		if err != nil {
			return Snapshot{}, err
		}
	}
	return next, nil
}

// WriteRegistry maintains the legacy registry export from an active snapshot.
func WriteRegistry(dir string, snapshot Snapshot) error {
	path := filepath.Join(dir, "users")
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(current, []byte(snapshot.Registry)) {
		return nil
	}
	return WritePrivate(path, []byte(snapshot.Registry))
}

func WritePrivate(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".node-policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	err = os.Rename(file.Name(), path)
	if err != nil || runtime.GOOS == "windows" {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

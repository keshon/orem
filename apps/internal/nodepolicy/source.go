package nodepolicy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

// Source exchanges the applied version for the next signed state.
type Source struct {
	URL                 *url.URL
	Token               string
	Dir                 string
	Node                string
	Key                 ed25519.PublicKey
	RelayPort           uint16
	RelayRoute          string
	ListenerPorts       string
	MultiListener       bool
	Unified             bool
	LinkKey             string
	SoftwareVersion     string
	UpgradeRepository   string
	UpgradeStatus       func() string
	ScheduleUpgrade     func(context.Context, Upgrade) error
	OccupiedPorts       func() (string, error)
	MTLSCapabilityReady func() bool
}

// Candidate is a verified policy received from the controller.
type Candidate struct {
	Snapshot Snapshot
	signed   []byte
}

func (s Source) Install(candidate Candidate) (Snapshot, error) {
	if s.Unified {
		version, digest, err := s.highWater()
		if err != nil {
			return Snapshot{}, err
		}
		if candidate.Snapshot.Version < version || candidate.Snapshot.Version == version && Digest(candidate.signed) != digest {
			return Snapshot{}, errors.New("candidate conflicts with the local policy high-water mark")
		}
		return stage(s.Dir, s.Node, s.Key, candidate.signed)
	}
	return Apply(s.Dir, s.Node, s.Key, candidate.signed)
}

// Commit publishes the verified candidate as the authoritative local policy.
func (s Source) Commit(candidate Candidate) error {
	_, err := verify(candidate.signed, s.Node, s.Key)
	if err != nil {
		return err
	}
	staged, err := os.ReadFile(filepath.Join(s.Dir, "node-policy.json"))
	if err != nil {
		return err
	}
	if !bytes.Equal(staged, candidate.signed) {
		return errors.New("candidate is no longer the staged policy")
	}
	return WritePrivate(filepath.Join(s.Dir, "node-active.json"), staged)
}

func (s Source) Fetch(ctx context.Context, client *http.Client, applied uint64) (Candidate, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL.String(), nil)
	if err != nil {
		return Candidate{}, errors.New("invalid policy request")
	}
	request.Header.Set("Authorization", "Bearer "+s.Token)
	request.Header.Set("X-Applied-Policy", fmt.Sprint(applied))
	version, digest, err := s.highWater()
	if err != nil {
		return Candidate{}, err
	}
	if version != 0 {
		request.Header.Set("X-OREM-Policy-High-Water", fmt.Sprint(version))
		request.Header.Set("X-OREM-Policy-Digest", digest)
	}
	if s.ListenerPorts != "" {
		request.Header.Set("X-Relay-Listen-Ports", s.ListenerPorts)
	}
	if s.MultiListener {
		request.Header.Set("X-Relay-Multi-Listener", "1")
	}
	if s.Unified {
		if s.OccupiedPorts != nil {
			ports, err := s.OccupiedPorts()
			if err != nil {
				ports = "unavailable"
			}
			request.Header.Set("X-OREM-Occupied-Ports", ports)
		}
		request.Header.Set("X-OREM-Node", "1")
		request.Header.Set("X-OREM-Protocols", "1")
		if s.MTLSCapabilityReady == nil || s.MTLSCapabilityReady() {
			request.Header.Set("X-OREM-Streams", "1")
			request.Header.Set("X-OREM-TCP-Peers", "1")
		}
		request.Header.Set("X-OREM-Protocol-Switches", "1")
		request.Header.Set("X-OREM-Link-Key", s.LinkKey)
		if s.ScheduleUpgrade != nil {
			request.Header.Set("X-OREM-Software", s.SoftwareVersion)
			request.Header.Set("X-OREM-Upgrade", "1")
			if s.UpgradeRepository != "" {
				request.Header.Set("X-OREM-Upgrade-Repository", s.UpgradeRepository)
			}
			if s.UpgradeStatus != nil {
				request.Header.Set("X-OREM-Upgrade-Status", s.UpgradeStatus())
			}
		}
	}
	if s.RelayPort != 0 {
		request.Header.Set("X-Relay-Gateway-Port", fmt.Sprint(s.RelayPort))
	}
	response, err := client.Do(request)
	if err != nil {
		return Candidate{}, errors.New("policy master unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Candidate{}, fmt.Errorf("policy master returned HTTP %d", response.StatusCode)
	}

	signed, err := io.ReadAll(io.LimitReader(response.Body, MaxSnapshot+1))
	if err != nil {
		return Candidate{}, err
	}
	snapshot, err := verify(signed, s.Node, s.Key)
	if err != nil {
		return Candidate{}, err
	}
	if snapshot.Version < applied {
		return Candidate{}, errors.New("policy version moved backwards")
	}
	if s.Unified {
		if snapshot.Links == nil && !snapshot.OptionalLinks || (snapshot.Relay != nil && snapshot.Relay.Route != s.Node) {
			return Candidate{}, errors.New("policy does not belong to this node")
		}
		return Candidate{Snapshot: snapshot, signed: signed}, nil
	}
	if snapshot.Links != nil {
		return Candidate{}, errors.New("received private links on a legacy policy channel")
	}
	if s.RelayRoute == "" && snapshot.Relay != nil {
		return Candidate{}, errors.New("received relay configuration on an exit policy channel")
	}
	if s.RelayRoute != "" && (snapshot.Relay == nil || snapshot.Relay.Route != s.RelayRoute ||
		snapshot.Registry != "" || snapshot.RelayControl != "" || len(snapshot.RelayRoutes) != 0) {
		return Candidate{}, errors.New("policy does not belong to this relay route")
	}
	return Candidate{Snapshot: snapshot, signed: signed}, nil
}

func (s Source) highWater() (uint64, string, error) {
	var version uint64
	var digest string
	for _, name := range []string{"node-policy.json", "node-active.json"} {
		raw, err := os.ReadFile(filepath.Join(s.Dir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, "", err
		}
		snapshot, err := verify(raw, s.Node, s.Key)
		if err != nil {
			return 0, "", err
		}
		if snapshot.Version > version {
			version, digest = snapshot.Version, Digest(raw)
		} else if snapshot.Version == version && Digest(raw) != digest {
			return 0, "", errors.New("conflicting local snapshots at the same policy version")
		}
	}
	return version, digest, nil
}

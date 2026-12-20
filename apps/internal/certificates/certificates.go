// Package certificates publishes a validated certificate and key as one file.
package certificates

import (
	"bytes"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

type Source struct {
	Host, TLSDir, State string
	mu                  sync.Mutex
}

func (s *Source) Path() string { return filepath.Join(s.State, "exit", "tls", "certificate.pem") }

// Refresh retains the last valid bundle during an incomplete source update.
func (s *Source) Refresh() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, _ := os.ReadFile(s.Path())
	currentPair, currentErr := s.parse(current)
	var candidates []string
	if s.TLSDir != "" {
		candidates = []string{filepath.Join(s.TLSDir, "cert.pem")}
	} else {
		candidates, _ = filepath.Glob(filepath.Join(s.State, "exit", "data", "caddy", "certificates", "*", s.Host, s.Host+".crt"))
	}
	var best []byte
	var latest time.Time
	for _, cert := range candidates {
		key := strings.TrimSuffix(cert, ".crt") + ".key"
		if s.TLSDir != "" {
			key = filepath.Join(s.TLSDir, "key.pem")
		}
		certPEM, err := os.ReadFile(cert)
		if err != nil {
			continue
		}
		keyPEM, err := os.ReadFile(key)
		if err != nil {
			continue
		}
		bundle := bytes.Join([][]byte{certPEM, keyPEM}, []byte("\n"))
		pair, err := s.parse(bundle)
		if err == nil && pair.Leaf.NotAfter.After(latest) {
			best, latest = bundle, pair.Leaf.NotAfter
		}
	}
	if len(best) == 0 {
		if currentErr == nil {
			return nil
		}
		return errors.New("valid exit TLS certificate unavailable")
	}
	if currentErr == nil && (bytes.Equal(current, best) || currentPair.Leaf.NotAfter.After(latest)) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.Path()), 0700); err != nil {
		return err
	}
	return nodepolicy.WritePrivate(s.Path(), best)
}

func (s *Source) parse(bundle []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(bundle, bundle)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	if pair.Leaf.VerifyHostname(s.Host) != nil || now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return tls.Certificate{}, errors.New("certificate is not valid for the exit hostname")
	}
	return pair, nil
}

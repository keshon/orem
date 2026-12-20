// Package certificates provides Caddy's external TLS certificate manager.
package certificates

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/certmagic"
)

func init() { caddy.RegisterModule(new(File)) }

type File struct {
	Host string `json:"host"`
	Path string `json:"path"`

	mu   sync.Mutex
	hash [32]byte
	pair *tls.Certificate
}

func (*File) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "tls.get_certificate.orem_file", New: func() caddy.Module { return new(File) }}
}

func (f *File) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if !d.AllArgs(&f.Host, &f.Path) {
			return d.ArgErr()
		}
	}
	return nil
}

func (f *File) Provision(caddy.Context) error {
	_, err := f.load()
	return err
}

func (f *File) GetCertificate(_ context.Context, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, f.Host) {
		return nil, errors.New("unexpected TLS server name")
	}
	return f.load()
}

func (f *File) load() (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	bundle, err := os.ReadFile(f.Path)
	if err == nil {
		hash := sha256.Sum256(bundle)
		if f.pair == nil || hash != f.hash {
			pair, parseErr := tls.X509KeyPair(bundle, bundle)
			if parseErr == nil && pair.Leaf.VerifyHostname(f.Host) == nil && !now.Before(pair.Leaf.NotBefore) && now.Before(pair.Leaf.NotAfter) {
				f.pair, f.hash = &pair, hash
			}
		}
	}
	if f.pair == nil || now.Before(f.pair.Leaf.NotBefore) || !now.Before(f.pair.Leaf.NotAfter) {
		return nil, errors.New("valid certificate bundle unavailable")
	}
	return f.pair, nil
}

var _ certmagic.Manager = (*File)(nil)

package relay

import (
	"crypto/tls"
	"errors"
	"os"
	"time"
)

type signerFiles struct {
	cert   string
	key    string
	active string
}

func (s signerFiles) load(now time.Time) (tls.Certificate, error) {
	var pair tls.Certificate
	var err error
	if s.active != "" {
		var bundle []byte
		bundle, err = os.ReadFile(s.active)
		switch {
		case err == nil:
			pair, err = tls.X509KeyPair(bundle, bundle)
		case errors.Is(err, os.ErrNotExist):
			pair, err = tls.LoadX509KeyPair(s.cert, s.key)
		}
	} else {
		pair, err = tls.LoadX509KeyPair(s.cert, s.key)
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	if !pair.Leaf.IsCA || now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return tls.Certificate{}, errors.New("invalid or expired relay CA")
	}
	return pair, nil
}

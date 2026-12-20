package gateway

import (
	"crypto/tls"
	"errors"
	"os"
	"time"
)

type Signer struct {
	Cert   string
	Key    string
	Active string
}

func (s Signer) Load(now time.Time) (tls.Certificate, error) {
	var pair tls.Certificate
	var err error
	if s.Active != "" {
		var bundle []byte
		bundle, err = os.ReadFile(s.Active)
		switch {
		case err == nil:
			pair, err = tls.X509KeyPair(bundle, bundle)
		case errors.Is(err, os.ErrNotExist):
			pair, err = tls.LoadX509KeyPair(s.Cert, s.Key)
		}
	} else {
		pair, err = tls.LoadX509KeyPair(s.Cert, s.Key)
	}
	if err != nil {
		return tls.Certificate{}, err
	}
	if !pair.Leaf.IsCA || now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return tls.Certificate{}, errors.New("invalid or expired relay CA")
	}
	return pair, nil
}

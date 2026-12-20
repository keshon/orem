package relay

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/enrollment"
)

func TestRelayCertificateWarningTracksRegisteredKeyAndPresentedLeaf(t *testing.T) {
	store := enrollment.Store(t.TempDir())
	dir := t.TempDir()
	observations := relayObservations{dir: dir, routes: make(map[string]relayObservation)}
	now := time.Now().UTC()
	key := []byte("first-key")
	err := store.Register("entry-a", key)
	if err != nil {
		t.Fatal(err)
	}
	err = store.Register("entry-b", []byte("second-key"))
	if err != nil {
		t.Fatal(err)
	}

	observations.record("entry-a", &x509.Certificate{
		Raw: []byte("old"), RawSubjectPublicKeyInfo: key, NotAfter: now.Add(20 * 24 * time.Hour),
	}, nil)
	observations.record("entry-b", &x509.Certificate{
		Raw: []byte("different key"), RawSubjectPublicKeyInfo: key, NotAfter: now.Add(time.Hour),
	}, nil)
	warning, unknown := checkRelayCertificates(store, dir, now)
	if warning == nil || !strings.Contains(warning.Error(), "entry-a") || strings.Contains(warning.Error(), "entry-b") {
		t.Fatalf("unexpected expiry warning: %v", warning)
	}
	if unknown == nil || !strings.Contains(unknown.Error(), "entry-b") {
		t.Fatalf("want coverage warning for key mismatch, got %v", unknown)
	}

	observations.record("entry-a", &x509.Certificate{
		Raw: []byte("renewed"), RawSubjectPublicKeyInfo: key, NotAfter: now.Add(90 * 24 * time.Hour),
	}, nil)
	warning, _ = checkRelayCertificates(store, dir, now)
	if warning != nil {
		t.Fatalf("renewed certificate should clear the warning: %v", warning)
	}
}

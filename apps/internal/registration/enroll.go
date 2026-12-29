package registration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// Enroll journals a local bearer before redeeming the invitation. A lost
// response can be retried with the same key and bearer without re-registration.
func Enroll(ctx context.Context, endpoint *url.URL, invitation, dir, publicKey string) (string, error) {
	path := filepath.Join(dir, "node-token")
	marker := filepath.Join(dir, "node-enrolled")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		var key [32]byte
		_, err = rand.Read(key[:])
		if err != nil {
			return "", err
		}
		raw = []byte(hex.EncodeToString(key[:]) + "\n")
		err = nodepolicy.WritePrivate(path, raw)
		if err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("invalid saved node bearer")
	}
	if markerData, err := os.ReadFile(marker); err == nil {
		if strings.TrimSpace(string(markerData)) != publicKey {
			return "", errors.New("saved enrollment belongs to a different WireGuard identity")
		}
		return token, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	digest := sha256.Sum256([]byte(token))
	payload, err := json.Marshal(struct {
		PublicKey string `json:"publicKey"`
		TokenHash string `json:"tokenHash"`
	}{publicKey, hex.EncodeToString(digest[:])})
	if err != nil {
		return "", err
	}
	address := *endpoint
	address.Path += "/enroll"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, address.String(), bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+invitation)
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return "", errors.New("node enrollment controller unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return "", fmt.Errorf("node enrollment returned HTTP %d", response.StatusCode)
	}
	err = nodepolicy.WritePrivate(marker, []byte(publicKey+"\n"))
	if err != nil {
		return "", err
	}
	return token, nil
}

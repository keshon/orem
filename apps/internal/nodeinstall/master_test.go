package nodeinstall

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/keshon/orem/apps/internal/nodes"
	"github.com/keshon/orem/apps/internal/relay"
)

func TestImportLegacyMasterKeepsIssuerAndPeers(t *testing.T) {
	root := t.TempDir()
	state := t.TempDir()
	source := filepath.Join(root, "fixture-pki")
	name := "route-gateway.internal"
	err := relay.EnsureGatewayIdentity(source, name)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"data/relay-signer/rotation", "data/relay-gateway", ".state/relay-enrollment/peers", "data/relay-observations", "data/relay-rotation", "data/caddy/caddy"} {
		err = os.MkdirAll(filepath.Join(root, dir), 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	signer, err := os.ReadFile(filepath.Join(source, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	first, rest := pem.Decode(signer)
	second, _ := pem.Decode(rest)
	if first == nil || second == nil {
		t.Fatal("invalid fixture signer")
	}
	for _, block := range []*pem.Block{first, second} {
		file := "ca.key"
		if block.Type == "CERTIFICATE" {
			file = "ca.pem"
		}
		err = os.WriteFile(filepath.Join(root, "data", "relay-signer", file), pem.EncodeToMemory(block), 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"gateway.pem", "gateway.key", "ca.pem"} {
		err = copyStateFile(filepath.Join(source, file), filepath.Join(root, "data", "relay-gateway", file))
		if err != nil {
			t.Fatal(err)
		}
	}
	peer := filepath.Join(root, ".state", "relay-enrollment", "peers", "fixture")
	err = os.WriteFile(peer, []byte("identity"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	registration := nodes.Registration{LegacyRoot: root, StateDir: state, GatewayName: name}
	err = importMasterState(registration)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(peer, []byte("changed"), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = importMasterState(registration)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"gateway.pem", "gateway.key", "ca.pem"} {
		want, _ := os.ReadFile(filepath.Join(source, file))
		got, err := os.ReadFile(filepath.Join(state, "exit", "pki", file))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("gateway identity changed: %s", file)
		}
	}
	raw, err := os.ReadFile(filepath.Join(state, "exit", "peers", "peers", "fixture"))
	if err != nil || string(raw) != "identity" {
		t.Fatal("retry replaced imported enrollment state")
	}
	err = relay.EnsureGatewayIdentity(filepath.Join(state, "exit", "pki"), name)
	if err != nil {
		t.Fatal(err)
	}
}

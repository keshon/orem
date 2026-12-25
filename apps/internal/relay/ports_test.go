package relay

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOccupiedPortsIncludeWildcardIPv6AndUDP(t *testing.T) {
	dir := t.TempDir()
	for name, rows := range map[string]string{
		"tcp":  "0: 00000000:7530 00000000:0000 0A\n1: 0100007F:7531 00000000:0000 01\n",
		"tcp6": "0: 00000000000000000000000000000000:7532 00000000:0000 0A\n",
		"udp":  "0: 00000000:7530 00000000:0000 07\n1: 00000000:7533 00000000:0000 07\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("headings\n"+rows), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := readOccupiedPorts(dir)
	if err != nil || got != "30000,30002,30003" {
		t.Fatalf("ports = %q, error = %v", got, err)
	}
	if err := os.Remove(filepath.Join(dir, "udp")); err != nil {
		t.Fatal(err)
	}
	if _, err := readOccupiedPorts(dir); err == nil {
		t.Fatal("an unreadable socket table must not be reported as free ports")
	}
}

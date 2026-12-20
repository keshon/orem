package telemetry

import (
	"path/filepath"
	"testing"
)

func TestLedgerRetriesAndReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	login := "u1111111111111111"
	first := Report{Epoch: "0123456789abcdef", Bytes: map[string]uint64{login: 50}}
	for range 2 {
		if err = l.Observe("exit", first); err != nil {
			t.Fatal(err)
		}
	}
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first.Bytes[login] = 45
	if err = l.Observe("exit", first); err != nil {
		t.Fatal(err)
	}
	first.Bytes[login] = 70
	if err = l.Observe("exit", first); err != nil {
		t.Fatal(err)
	}
	reset := Report{Epoch: "fedcba9876543210", Bytes: map[string]uint64{login: 12}}
	if err = l.Observe("exit", reset); err != nil {
		t.Fatal(err)
	}
	if err = l.Observe("another-exit", reset); err != nil {
		t.Fatal(err)
	}
	report, _ := l.Snapshot()
	if report.Bytes[login] != 94 {
		t.Fatalf("replayed or reset counters miscounted: %d", report.Bytes[login])
	}
}

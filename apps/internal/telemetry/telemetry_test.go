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

func TestRetiredEpochCannotBeCountedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.json")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const login = "u1111111111111111"
	old := Report{Epoch: "0123456789abcdef", Bytes: map[string]uint64{login: 50}}
	next := Report{Epoch: "fedcba9876543210", Bytes: map[string]uint64{login: 20}}
	if err = l.Observe("xray", old); err != nil {
		t.Fatal(err)
	}
	if err = l.Observe("xray", next); err != nil {
		t.Fatal(err)
	}
	if err = l.Compact("xray", map[string]bool{next.Epoch: true}); err != nil {
		t.Fatal(err)
	}
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Observe("xray", old); err != nil {
		t.Fatal(err)
	}
	if _, exists := l.state.Sources["xray:"+old.Epoch]; exists {
		t.Fatal("retired counter map recreated")
	}
	report, _ := l.Snapshot()
	if report.Bytes[login] != 70 {
		t.Fatalf("replay of retired epoch changed total: %d", report.Bytes[login])
	}
}

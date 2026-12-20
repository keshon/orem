package stackstate

import (
	"reflect"
	"slices"
	"testing"
)

func TestParseAccountFormats(t *testing.T) {
	tests := []struct {
		row  string
		want Account
	}{
		{"alice:login:password", Account{Name: "alice", Login: "login", Password: "password", FieldCount: 3}},
		{"alice:login:password:disabled:2026-01-01", Account{Name: "alice", Login: "login", Password: "password", Status: "disabled", Created: "2026-01-01", FieldCount: 5}},
		{"alice:login:password:enabled:2026-01-01:token:direct,west", Account{Name: "alice", Login: "login", Password: "password", Status: "enabled", Created: "2026-01-01", Token: "token", Routes: "direct,west", FieldCount: 7}},
	}
	for _, test := range tests {
		if got := ParseAccount(test.row); got != test.want {
			t.Errorf("ParseAccount(%q) = %+v, want %+v", test.row, got, test.want)
		}
	}
}

func TestRouteRowsKeepsMetadata(t *testing.T) {
	got := slices.Collect(RouteRows("\n  west\t192.0.2.1:443\r\n# relay-exit west remote 192.0.2.1:443\n"))
	want := [][]string{
		{"west", "192.0.2.1:443"},
		{"#", "relay-exit", "west", "remote", "192.0.2.1:443"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RouteRows = %v, want %v", got, want)
	}
}

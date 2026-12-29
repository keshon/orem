package stackstate

import (
	"strings"
	"testing"
)

func TestExitHostname(t *testing.T) {
	for host, want := range map[string]bool{"a-b.example": true, "127.0.0.1": false, "a..example": false, "a.-b.example": false, "a.b-.example": false, strings.Repeat("a", 64) + ".example": false} {
		if ValidExitHost(host) != want {
			t.Errorf("unexpected validation for %q", host)
		}
	}
}

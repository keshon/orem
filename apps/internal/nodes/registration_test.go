package nodes

import (
	"strings"
	"testing"
)

func TestFreshExitRegistration(t *testing.T) {
	valid := Registration{ID: "archive", PolicyURL: "https://master.example.com/exit-policy/archive", Token: strings.Repeat("a", 64), PublicKey: strings.Repeat("b", 64), ExitHost: "archive.example.com", GatewayPort: 17442}
	err := valid.Validate()
	if err != nil {
		t.Fatal(err)
	}
	withWebsite := valid
	withWebsite.WebUpstream = "https://192.0.2.12"
	err = withWebsite.Validate()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func(*Registration)
	}{
		{"invalid host", func(r *Registration) { r.ExitHost = "archive.example.com/evil" }},
		{"no gateway", func(r *Registration) { r.GatewayPort = 0 }},
		{"gateway conflict", func(r *Registration) { r.GatewayPort = 8081 }},
		{"website fallback gateway conflict", func(r *Registration) { r.GatewayPort = 9446 }},
		{"website fallback relay conflict", func(r *Registration) { r.FirstPort = 9446; r.LastPort = 9446 }},
		{"relay conflict", func(r *Registration) { r.FirstPort = 8080; r.LastPort = 8082 }},
		{"relative state", func(r *Registration) { r.StateDir = "state" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := valid
			test.change(&r)
			if r.Validate() == nil {
				t.Fatal("accepted invalid managed exit")
			}
		})
	}
}

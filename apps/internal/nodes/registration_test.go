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

func TestWebsiteOrigin(t *testing.T) {
	registration := Registration{ExitHost: "exit.example.com", GatewayPort: 17442, FirstPort: 29443, LastPort: 29450}
	for _, test := range []struct {
		origin string
		valid  bool
	}{
		{"", true},
		{"https://origin.example.com:8444", true},
		{"http://127.0.0.1:13000", true},
		{"http://[::1]:13000", true},
		{"http://localhost:13000", false},
		{"http://192.168.1.10:13000", false},
		{"http://127.0.0.1", false},
		{"http://127.0.0.1:65536", false},
		{"http://127.0.0.1:80", false},
		{"http://127.0.0.1:9446", false},
		{"http://127.0.0.1:17442", false},
		{"http://127.0.0.1:29444", false},
		{"http://127.0.0.1:13000/path", false},
		{"http://127.0.0.1:13000?", false},
		{"http://user@127.0.0.1:13000", false},
		{"https://EXIT.example.com.", false},
	} {
		t.Run(test.origin, func(t *testing.T) {
			r := registration
			r.WebUpstream = test.origin
			if err := r.ValidateWebUpstream(); (err == nil) != test.valid {
				t.Fatalf("valid = %v, got %v", test.valid, err)
			}
		})
	}
}

package stackstate

import (
	"strings"
	"testing"
)

func TestCredentialScopeAndRotation(t *testing.T) {
	account := Account{Name: "default", Login: "u1234567890abcdef", Password: strings.Repeat("a", 64), Status: "enabled", FieldCount: 5}
	first := Route{ID: "first", ExitID: "local"}
	second := Route{ID: "second", ExitID: "local"}
	naive, err := account.CredentialFor(first, Naive)
	if err != nil || naive.Secret != account.Password || naive.Login != account.Login {
		t.Fatal("deployed Naive credential changed")
	}
	used := map[string]bool{}
	for _, protocol := range []Protocol{VLESS, Trojan, Hysteria2} {
		for _, route := range []Route{first, second} {
			credential, err := account.CredentialFor(route, protocol)
			if err != nil || used[credential.Secret] || credential.Secret == account.Password {
				t.Fatal("protocol or route credential was reused")
			}
			used[credential.Secret] = true
			renamed := account
			renamed.Name = "renamed"
			same, err := renamed.CredentialFor(route, protocol)
			if err != nil || same != credential {
				t.Fatal("renaming changed credentials")
			}
			rotated := account
			rotated.Password = strings.Repeat("b", 64)
			changed, err := rotated.CredentialFor(route, protocol)
			if err != nil || changed == credential {
				t.Fatal("rotation did not invalidate credential")
			}
		}
	}
	account.Routes = "first"
	if _, err = account.CredentialFor(second, Trojan); err == nil {
		t.Fatal("revoked route received engine credential")
	}
}

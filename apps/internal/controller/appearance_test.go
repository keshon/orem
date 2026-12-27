package controller

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keshon/orem/apps/internal/profiles"
	"github.com/keshon/orem/apps/internal/stackstate"
)

func TestCLILinkUsesDefaultAndSavedAppearance(t *testing.T) {
	root := t.TempDir()
	catalog, err := stackstate.ParseCatalog("# node-id exit:local FIN\n", "exit.example.com", "", "bundled")
	if err != nil {
		t.Fatal(err)
	}
	account := stackstate.Account{Name: "alice", Login: "u1111111111111111", Password: strings.Repeat("a", 64), Status: "enabled"}
	stack := stackstate.Stack{Catalog: catalog, Accounts: []stackstate.Account{account}}
	before, err := readUser(root, stack, "link", "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(strings.TrimSpace(before))
	if err != nil || link.Fragment != "Naive--FIN" {
		t.Fatal("CLI default differs from subscription format", before, err)
	}
	err = os.Mkdir(filepath.Join(root, ".state"), 0700)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(root, ".state", profiles.AppearanceFile), []byte(`{"title":"OREM","format":"{exit} · {protocol}"}`), 0600)
	if err != nil {
		t.Fatal(err)
	}
	after, err := readUser(root, stack, "link", "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	link, err = url.Parse(strings.TrimSpace(after))
	oldBase, _, _ := strings.Cut(before, "#")
	newBase, _, _ := strings.Cut(after, "#")
	if err != nil || link.Fragment != "FIN · Naive" || oldBase != newBase {
		t.Fatal("CLI custom format changed connection data", after, err)
	}
}

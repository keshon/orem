package conventions

import (
	"bytes"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func repositoryRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locating convention tests")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func formatted(raw []byte) (bool, error) {
	want, err := format.Source(raw)
	if err != nil {
		return false, err
	}
	// Git may check out CRLF on Windows; gofmt's whitespace rules still apply.
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	return bytes.Equal(raw, want), nil
}

func TestGoFormatting(t *testing.T) {
	root := repositoryRoot(t)
	for _, module := range []string{"apps", "caddy"} {
		err := filepath.WalkDir(filepath.Join(root, module), func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if entry.Name() == "vendor" || strings.HasPrefix(entry.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}

			raw := readFile(t, path)
			ok, err := formatted(raw)
			if err != nil {
				return err
			}
			if !ok {
				t.Errorf("run gofmt -w %s", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func allowedImport(owner, dependency string) bool {
	const module = "github.com/keshon/orem/apps/"
	if !strings.HasPrefix(dependency, module) {
		return true
	}
	switch owner {
	case "profiles":
		return dependency == module+"internal/stackstate"
	case "stackstate", "nodepolicy", "transport":
		return false
	}
	if strings.HasPrefix(owner, "controller/") || owner == "controller" {
		return dependency != module+"internal/panel" && !strings.HasPrefix(dependency, module+"internal/panel/")
	}
	if owner == "relay" || owner == "exitnode" || strings.HasPrefix(owner, "exitnode/") {
		return dependency != module+"internal/agent" && !strings.HasPrefix(dependency, module+"internal/agent/")
	}
	return true
}

func TestFoundationImports(t *testing.T) {
	root := repositoryRoot(t)
	base := filepath.Join(root, "apps", "internal")
	err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		owner, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}
		owner = filepath.ToSlash(owner)
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			file := filepath.Join(path, entry.Name())
			source, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range source.Imports {
				dependency, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if !allowedImport(owner, dependency) {
					t.Errorf("%s imports %s: update the documented boundary before adding an application dependency", file, dependency)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPackageEntryFiles(t *testing.T) {
	for _, module := range []string{"apps", "caddy"} {
		err := filepath.WalkDir(filepath.Join(repositoryRoot(t), module), func(dir string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return err
			}
			if d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			files, err := filepath.Glob(filepath.Join(dir, "*.go"))
			if err != nil {
				return err
			}
			count := 0
			entry := ""
			found := false
			for _, file := range files {
				if strings.HasSuffix(file, "_test.go") {
					continue
				}
				source, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.PackageClauseOnly)
				if err != nil {
					return err
				}
				count++
				entry = source.Name.Name + ".go"
				found = found || filepath.Base(file) == entry
			}
			if count > 1 && !found {
				t.Errorf("%s needs %s as its entry point", dir, entry)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func hasCommand(raw, command string) bool {
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == command {
			return true
		}
	}
	return false
}

func TestDocumentedChecks(t *testing.T) {
	root := repositoryRoot(t)
	doc := string(readFile(t, filepath.Join(root, "docs", "conventions.md")))
	workflow := string(readFile(t, filepath.Join(root, ".github", "workflows", "check.yml")))
	for _, command := range []string{
		"go test ./...",
		"go vet ./...",
		"node tests/relay_installer.cjs",
		"node tests/topology-routing.cjs",
		"node tests/route-names.cjs",
		"node tests/subscription-appearance.cjs",
	} {
		if !hasCommand(doc, command) || !hasCommand(workflow, command) {
			t.Errorf("document and CI must both list %q as a complete command", command)
		}
	}
}

func TestCheckersRejectViolations(t *testing.T) {
	for _, sample := range []struct {
		source string
		want   bool
	}{
		{"package sample\n\nvar value = 1\n", true},
		{"package sample\r\n\r\nvar value = 1\r\n", true},
		{"package sample;var value=1", false},
	} {
		ok, err := formatted([]byte(sample.source))
		if err != nil || ok != sample.want {
			t.Errorf("formatting %q: got %t, %v; want %t", sample.source, ok, err, sample.want)
		}
	}
	const internal = "github.com/keshon/orem/apps/internal/"
	if allowedImport("controller/fleet", internal+"panel") || allowedImport("exitnode/naive", internal+"agent") || !allowedImport("agent", internal+"relay") {
		t.Error("wrong dependency direction")
	}
	const state = "github.com/keshon/orem/apps/internal/stackstate"
	if !allowedImport("profiles", state) || allowedImport("transport", state) || allowedImport("profiles", state+"extra") {
		t.Error("foundation import boundary is not enforced")
	}
	if !hasCommand("  go test ./...\r\n", "go test ./...") || hasCommand("# go test ./...", "go test ./...") {
		t.Error("command matching must require a complete line")
	}
}

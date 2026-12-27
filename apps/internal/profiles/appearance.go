package profiles

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/keshon/orem/apps/internal/stackstate"
)

const AppearanceFile = "subscription-appearance.json"
const DefaultTitle = "OREM"
const DefaultFormat = "{protocol}--{path}"

type Appearance struct {
	Title  string `json:"title"`
	Format string `json:"format"`
}

type NameExample struct {
	Protocol string `json:"protocol"`
	Path     string `json:"path"`
	Exit     string `json:"exit"`
}

func ReadAppearance(root string) (Appearance, error) {
	raw, err := os.ReadFile(filepath.Join(root, ".state", AppearanceFile))
	if errors.Is(err, os.ErrNotExist) {
		return Appearance{}, nil
	}
	if err != nil {
		return Appearance{}, err
	}
	var appearance Appearance
	err = json.Unmarshal(raw, &appearance)
	if err != nil {
		return Appearance{}, err
	}
	if appearance.InvalidField() != "" {
		return Appearance{}, errors.New("invalid subscription appearance")
	}
	return appearance, nil
}

func (a Appearance) Effective() Appearance {
	if a.Title == "" {
		a.Title = DefaultTitle
	}
	if a.Format == "" {
		a.Format = DefaultFormat
	}
	return a
}

// InvalidField validates the two plain-text fields; templates only substitute
// these three variables and cannot evaluate expressions.
func (a Appearance) InvalidField() string {
	if !appearanceText(a.Title, 64) {
		return "title"
	}
	if !appearanceText(a.Format, 128) {
		return "format"
	}
	rest := strings.NewReplacer("{protocol}", "", "{path}", "", "{exit}", "").Replace(a.Format)
	if strings.ContainsAny(rest, "{}") {
		return "format"
	}
	return ""
}

func appearanceText(text string, limit int) bool {
	return utf8.ValidString(text) && strings.TrimSpace(text) != "" && utf8.RuneCountInString(text) <= limit && !strings.ContainsFunc(text, unicode.IsControl)
}

func (a Appearance) Name(example NameExample) string {
	a = a.Effective()
	return strings.NewReplacer("{protocol}", example.Protocol, "{path}", example.Path, "{exit}", example.Exit).Replace(a.Format)
}

// Apply changes only fragments on the caller's freshly rendered profile slice.
func (a Appearance) Apply(c stackstate.Catalog, links []Profile) {
	for i := range links {
		route, _ := c.Route(links[i].Route)
		example := nameExample(c, route, links[i].Protocol)
		base, _, _ := strings.Cut(links[i].Link, "#")
		fragment := url.URL{Fragment: a.Name(example)}
		links[i].Link = base + "#" + fragment.EscapedFragment()
	}
}

func NameExamples(c stackstate.Catalog) []NameExample {
	var examples []NameExample
	for _, route := range c.Routes() {
		examples = append(examples, nameExample(c, route, stackstate.Naive))
		if route.Protocols == nil {
			continue
		}
		for _, protocol := range []stackstate.Protocol{stackstate.VLESS, stackstate.Trojan, stackstate.Hysteria2} {
			if c.Disabled.Enabled(protocol) {
				examples = append(examples, nameExample(c, route, protocol))
			}
		}
	}
	return examples
}

func nameExample(c stackstate.Catalog, route stackstate.Route, protocol stackstate.Protocol) NameExample {
	name := "Naive"
	switch protocol {
	case stackstate.VLESS:
		name = "VLESS"
	case stackstate.Trojan:
		name = "Trojan"
	case stackstate.Hysteria2:
		name = "Hysteria2"
	}
	return NameExample{Protocol: name, Path: subscriptionPath(c, route), Exit: subscriptionExit(c, route)}
}

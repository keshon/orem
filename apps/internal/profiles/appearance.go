package profiles

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/keshon/orem/apps/internal/stackstate"
)

const AppearanceFile = "subscription-appearance.json"
const DefaultTitle = "OREM"
const DefaultFormat = "{protocol}--{path}"
const DefaultSeparator = "-"

type Appearance struct {
	Title  string `json:"title"`
	Format string `json:"format"`
	// Nil retains the default for older settings; an empty separator is explicit.
	Separator *string `json:"separator"`
	Reverse   bool    `json:"reverse"`
}

type NameExample struct {
	Protocol string   `json:"protocol"`
	Nodes    []string `json:"nodes"`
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
	// Retired templates must not make existing subscriptions unavailable.
	if strings.Contains(appearance.Format, "{exit}") {
		appearance.Format = DefaultFormat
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
	if a.Separator == nil {
		separator := DefaultSeparator
		a.Separator = &separator
	}
	return a
}

// InvalidField validates plain text and the two supported substitutions.
func (a Appearance) InvalidField() string {
	if !appearanceText(a.Title, 64) {
		return "title"
	}
	if !appearanceText(a.Format, 128) {
		return "format"
	}
	if a.Separator != nil && (!utf8.ValidString(*a.Separator) || utf8.RuneCountInString(*a.Separator) > 16 || strings.ContainsFunc(*a.Separator, unicode.IsControl)) {
		return "separator"
	}
	rest := strings.NewReplacer("{protocol}", "", "{path}", "").Replace(a.Format)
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
	nodes := example.Nodes
	if a.Reverse {
		nodes = slices.Clone(nodes)
		slices.Reverse(nodes)
	}
	path := strings.Join(nodes, *a.Separator)
	return strings.NewReplacer("{protocol}", example.Protocol, "{path}", path).Replace(a.Format)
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
	return NameExample{Protocol: name, Nodes: routeNodes(c, route)}
}

func routeNodes(c stackstate.Catalog, route stackstate.Route) []string {
	codes, labels := make(map[string]string), make(map[string]string)
	for _, value := range c.NodeCodes {
		codes[value.Key] = value.Value
	}
	for _, value := range c.NodeLabels {
		labels[value.Key] = value.Value
	}
	nodes := make([]string, 0, len(route.Hops)+1)
	for _, hop := range route.Hops {
		key := "relay:" + hop.Addr().String()
		name := codes[key]
		if name == "" {
			name = labels[key]
		}
		if name == "" {
			name = hop.Addr().String()
		}
		nodes = append(nodes, name)
	}
	exit := ""
	for _, names := range []map[string]string{codes, labels} {
		exit = names["exit:"+route.ExitID]
		if exit == "" && c.Master.ID != "" && route.ExitID == c.Master.ExitID {
			exit = names["exit:local"]
		}
		if exit != "" {
			break
		}
	}
	if exit == "" {
		exit = route.Host
	}
	if exit == "" {
		exit = route.ExitID
	}
	return append(nodes, exit)
}

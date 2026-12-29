package stackstate

import (
	"iter"
	"net/netip"
	"strings"
)

// Route describes the stable route identity, ordered relay listeners and destination.
type Route struct {
	ID         string
	ExitID     string
	Host       string
	Hops       []netip.AddrPort
	Members    string
	Protocols  *HysteriaConfig
	Generation string
}

func (r Route) ListenerID() string {
	if r.Generation != "" {
		return r.Generation
	}
	return r.ID
}

// RouteRows yields the fields of each nonblank routes.conf record. Comment
// records can contain route metadata and are kept for consumers that need it.
func RouteRows(config string) iter.Seq[[]string] {
	return func(yield func([]string) bool) {
		for line := range strings.SplitSeq(config, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && !yield(fields) {
				return
			}
		}
	}
}

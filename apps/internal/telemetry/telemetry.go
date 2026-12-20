package telemetry

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// Report contains cumulative byte counts keyed by stable account login.
// Epoch changes only when the counter source is replaced or reset.
type Report struct {
	Epoch string            `json:"epoch"`
	Bytes map[string]uint64 `json:"bytes"`
}

var loginPattern = regexp.MustCompile(`^u[0-9a-f]{16}$`)
var epochPattern = regexp.MustCompile(`^[A-Za-z0-9-]{16,96}$`)

func (r Report) Validate() error {
	if !epochPattern.MatchString(r.Epoch) || len(r.Bytes) > 10000 {
		return errors.New("invalid traffic counter epoch or size")
	}
	for login := range r.Bytes {
		if !loginPattern.MatchString(login) {
			return errors.New("invalid traffic counter login")
		}
	}
	return nil
}

type state struct {
	Epoch   string                       `json:"epoch"`
	Bytes   map[string]uint64            `json:"bytes"`
	Sources map[string]map[string]uint64 `json:"sources"`
	Updated time.Time                    `json:"updated"`
}

// Ledger persists high-water marks and totals together. Replayed samples
// contribute only their increase, including after a controller restart.
type Ledger struct {
	mu    sync.Mutex
	path  string
	state state
}

func Open(path string) (*Ledger, error) {
	l := &Ledger{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		l.state = state{Epoch: rand.Text(), Bytes: make(map[string]uint64), Sources: make(map[string]map[string]uint64)}
		err = l.save(l.state)
		return l, err
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(raw, &l.state)
	if err != nil || !epochPattern.MatchString(l.state.Epoch) || l.state.Bytes == nil || l.state.Sources == nil {
		return nil, errors.New("invalid persisted traffic ledger")
	}
	return l, nil
}

func (l *Ledger) Observe(source string, report Report) error {
	err := report.Validate()
	if err != nil {
		return err
	}
	if source == "" {
		return errors.New("missing traffic counter source")
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	id := source + ":" + report.Epoch
	previous := l.state.Sources[id]
	next := l.state
	next.Bytes = maps.Clone(next.Bytes)
	next.Sources = maps.Clone(next.Sources)
	latest := maps.Clone(previous)
	if latest == nil {
		latest = make(map[string]uint64)
	}
	for login, total := range report.Bytes {
		if total <= latest[login] {
			continue
		}
		delta := total - latest[login]
		if math.MaxUint64-next.Bytes[login] < delta {
			return errors.New("traffic counter overflow")
		}
		next.Bytes[login] += delta
		latest[login] = total
	}
	if maps.Equal(previous, latest) {
		return nil
	}
	next.Sources[id] = latest
	next.Updated = time.Now().UTC()
	err = l.save(next)
	if err != nil {
		return err
	}
	l.state = next
	return nil
}

func (l *Ledger) Snapshot() (Report, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Report{Epoch: l.state.Epoch, Bytes: maps.Clone(l.state.Bytes)}, l.state.Updated
}

func (l *Ledger) save(next state) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(l.path, raw)
}

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

// A runtime can reject a valid candidate if its resources cannot be activated.
type retryRuntime struct {
	source   nodepolicy.Source
	attempts int
}

func (r *retryRuntime) Restore(context.Context) (uint64, error) {
	snapshot, err := nodepolicy.Restore(r.source.Dir, r.source.Node, r.source.Key)
	return snapshot.Version, err
}

func (r *retryRuntime) Apply(_ context.Context, candidate nodepolicy.Candidate, _ uint64) error {
	r.attempts++
	if r.attempts == 1 {
		return errors.New("listener unavailable")
	}
	_, err := r.source.Install(candidate)
	return err
}

func TestAgentAcknowledgesOnlyAppliedPolicy(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const node = "exit-a"
	dir := t.TempDir()
	old, err := nodepolicy.Sign(node, 1, []byte("old registry"), private)
	if err != nil {
		t.Fatal(err)
	}
	next, err := nodepolicy.Sign(node, 2, []byte("new registry"), private)
	if err != nil {
		t.Fatal(err)
	}
	_, err = nodepolicy.Apply(dir, node, public, old)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Remove(filepath.Join(dir, "users"))
	if err != nil {
		t.Fatal(err)
	}

	type observation struct {
		version  string
		registry string
	}
	observations := make(chan observation, 8)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := os.ReadFile(filepath.Join(dir, "users"))
		if err != nil {
			t.Errorf("read local registry: %v", err)
		}
		select {
		case observations <- observation{r.Header.Get("X-Applied-Policy"), string(raw)}:
		default:
		}
		_, err = w.Write(next)
		if err != nil {
			t.Logf("response interrupted: %v", err)
		}
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source := nodepolicy.Source{URL: endpoint, Token: "test-token", Dir: dir, Node: node, Key: public}
	runtime := &retryRuntime{source: source}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx, source, runtime, 10*time.Millisecond, server.Client())
	}()
	defer func() {
		cancel()
		<-done
	}()

	for _, want := range []observation{{"1", "old registry"}, {"1", "old registry"}, {"2", "new registry"}} {
		select {
		case got := <-observations:
			if got != want {
				t.Fatalf("acknowledgement state = %+v, want %+v", got, want)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for policy acknowledgement")
		}
	}
}

type offlineRuntime struct {
	attempts int
}

func (r *offlineRuntime) Restore(context.Context) (uint64, error) {
	r.attempts++
	if r.attempts < 3 {
		return 0, errors.New("local resource unavailable")
	}
	return 7, nil
}

func (*offlineRuntime) Apply(context.Context, nodepolicy.Candidate, uint64) error {
	return errors.New("unexpected remote policy")
}

func TestAgentRetriesLocalRecoveryWhenControllerUnavailable(t *testing.T) {
	acks := make(chan string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case acks <- r.Header.Get("X-Applied-Policy"):
		default:
		}
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx, nodepolicy.Source{URL: endpoint, Node: "exit-a"}, &offlineRuntime{}, 10*time.Millisecond, server.Client())
	}()
	defer func() {
		cancel()
		<-done
	}()
	for _, want := range []string{"0", "0", "7", "7"} {
		select {
		case got := <-acks:
			if got != want {
				t.Fatalf("ack = %s, want %s", got, want)
			}
		case <-ctx.Done():
			t.Fatal("local recovery stopped during controller outage")
		}
	}
}

func TestUpgradeScheduledOnlyAfterPolicyApplication(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	target := nodepolicy.Upgrade{ID: strings.Repeat("a", 32), Version: strings.Repeat("b", 40), Digest: "sha256:" + strings.Repeat("c", 64)}
	signed, _, err := nodepolicy.UpdateSnapshot(filepath.Join(dir, "controller-policy"), nodepolicy.Snapshot{Node: "relay", Upgrade: &target}, private)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(signed) }))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source := nodepolicy.Source{URL: endpoint, Node: "relay", Key: public, Dir: dir}
	runtime := &retryRuntime{source: source}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	scheduled := false
	source.ScheduleUpgrade = func(_ context.Context, upgrade nodepolicy.Upgrade) error {
		if runtime.attempts != 2 || upgrade != target {
			t.Fatalf("scheduled before successful application: %d", runtime.attempts)
		}
		scheduled = true
		cancel()
		return nil
	}
	run(ctx, source, runtime, time.Millisecond, server.Client())
	if !scheduled {
		t.Fatal("applied signed upgrade did not schedule")
	}
}

package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeMCPSuite writes a suite of n MCP targets named t0..tn-1, each on its own path.
func writeMCPSuite(t *testing.T, url string, n int) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("name: parallel\ntargets:\n")
	for i := range n {
		fmt.Fprintf(&b, "  - name: t%d\n    mcpUrl: %s/%d\n    actionTool: act\n    undoTool: undo\n", i, url, i)
	}
	path := filepath.Join(t.TempDir(), "suite.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunSuiteConcurrentKeepsSuiteOrder(t *testing.T) {
	const n = 4
	var arrived atomic.Int64
	all := make(chan struct{})
	var seen [n]atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err == nil && !seen[i].Swap(true) {
			// Nobody is answered until every target is in flight, and then the
			// first in the file is answered last.
			if arrived.Add(1) == n {
				close(all)
			}
			select {
			case <-all:
				time.Sleep(time.Duration(n-i) * 20 * time.Millisecond)
			case <-time.After(5 * time.Second):
				t.Errorf("target %d ran alone", i)
			}
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	sr, err := RunSuiteConcurrent(context.Background(), writeMCPSuite(t, srv.URL, n), "", n)
	if err != nil {
		t.Fatal(err)
	}
	if len(sr.Entries) != n || sr.AllPassed {
		t.Fatalf("entries=%d all_passed=%v", len(sr.Entries), sr.AllPassed)
	}
	for i, e := range sr.Entries {
		if e.Name != fmt.Sprintf("t%d", i) {
			t.Fatalf("entry %d is %s", i, e.Name)
		}
	}
}

func TestRunSuiteConcurrentManifestTargets(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_test_token")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":[]}`))
	}))
	defer srv.Close()
	manifest, err := filepath.Abs(filepath.Join("..", "..", "..", "compensators", "github", "issue_label_add.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("targets:\n")
	for i := range 6 {
		fmt.Fprintf(&b, "  - name: t%d\n    manifest: %s\n    targetUrl: %s\n    input: {owner: acme, repo: widgets, issue_number: %d, label: x}\n", i, manifest, srv.URL, i+1)
	}
	path := filepath.Join(t.TempDir(), "suite.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	verdicts := func(concurrency int) string {
		sr, err := RunSuiteConcurrent(context.Background(), path, "", concurrency)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for _, e := range sr.Entries {
			if e.Report == nil {
				t.Fatalf("%s: %s", e.Name, e.Error)
			}
			fmt.Fprintf(&out, "%s=%s", e.Name, e.Verdict)
			for _, p := range e.Report.Phases {
				fmt.Fprintf(&out, ",%s", p.Status)
			}
			out.WriteString(";")
		}
		return out.String()
	}
	if want, got := verdicts(1), verdicts(6); got != want {
		t.Fatalf("parallel run differs from sequential:\n%s\n%s", got, want)
	}
}

func TestRunSuiteConcurrentCancel(t *testing.T) {
	var started atomic.Int64
	inFlight := make(chan struct{}, 16)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		started.Add(1)
		inFlight <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	path := writeMCPSuite(t, srv.URL, 6)
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := RunSuiteConcurrent(ctx, path, "", 2)
		done <- err
	}()
	<-inFlight
	<-inFlight
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight targets did not stop on cancel")
	}
	if n := started.Load(); n != 2 {
		t.Fatalf("%d requests reached the target, want 2", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines leaked: %d before, %d after", before, runtime.NumGoroutine())
		}
		http.DefaultClient.CloseIdleConnections()
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunSuiteConcurrentRejectsZero(t *testing.T) {
	if _, err := RunSuiteConcurrent(context.Background(), "unused.yaml", "", 0); err == nil {
		t.Fatal("expected error")
	}
}

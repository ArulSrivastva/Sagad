package verify

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gate"
)

const (
	webhookTestSecret = "test test test"
	webhookTestEnv    = "WEBHOOK_TEST_KEY"
)

// webhookEffects counts processed events in a file, so that a probe command can read it.
type webhookEffects struct {
	mu    sync.Mutex
	count int
	path  string
}

func newWebhookEffects(t *testing.T) *webhookEffects {
	t.Helper()
	e := &webhookEffects{path: filepath.Join(t.TempDir(), "state.json"), count: -1}
	if err := e.run(nil); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *webhookEffects) run([]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.count++
	return os.WriteFile(e.path, []byte(`{"emails_sent":`+strconv.Itoa(e.count)+`}`), 0o600)
}

func (e *webhookEffects) probeCmd() string {
	if runtime.GOOS == "windows" {
		return "type " + e.path
	}
	return "cat '" + e.path + "'"
}

func runWebhook(t *testing.T, e *webhookEffects, receiver http.Handler) *Report {
	t.Helper()
	t.Setenv(webhookTestEnv, webhookTestSecret)
	srv := httptest.NewServer(receiver)
	defer srv.Close()
	report, err := Run(context.Background(), Options{
		WebhookURL: srv.URL + "/hooks/private-path", WebhookSecretEnv: webhookTestEnv,
		ProbeCmd: e.probeCmd(), Input: map[string]any{"customer_id": "cus_1"}, Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := report.FormatTable()
	if strings.Contains(out, webhookTestSecret) || strings.Contains(out, "private-path") {
		t.Fatalf("report leaks the secret or the URL path:\n%s", out)
	}
	return report
}

func TestWebhookModePassesForCorrectReceiver(t *testing.T) {
	e := newWebhookEffects(t)
	report := runWebhook(t, e, NewWebhookHandler([]byte(webhookTestSecret), e.run))
	if !report.AllPassed || report.Passed != 4 || report.Mode != ModeWebhook {
		t.Fatalf("want 4 passed phases:\n%s", report.FormatTable())
	}
	if e.count != 1 {
		t.Fatalf("event ran %d times, want once", e.count)
	}
}

func TestWebhookModeCatchesFaultyReceivers(t *testing.T) {
	secret := []byte(webhookTestSecret)
	// signedAt checks a signature as of its own timestamp, so it never expires.
	signedAt := func(r *http.Request, body []byte) error {
		ts := r.Header.Get(gate.HeaderTimestamp)
		unix, _ := strconv.ParseInt(ts, 10, 64)
		return gate.VerifySignature(secret, ts, r.Header.Get(gate.HeaderSignature), body, time.Unix(unix, 0))
	}
	fresh := func(r *http.Request, body []byte) error {
		return gate.VerifySignature(secret, r.Header.Get(gate.HeaderTimestamp), r.Header.Get(gate.HeaderSignature), body, time.Now())
	}
	byID := func(r *http.Request) string { return r.Header.Get(HeaderWebhookID) }
	type check func(r *http.Request, body []byte) error

	tests := []struct {
		name       string
		check      check
		key        func(r *http.Request) string // what duplicates are recognized by, nil: nothing
		bad        int                          // status for a failed check
		seen       int                          // status for a duplicate
		noEffect   bool
		lateReject bool // runs the event before it checks the signature
		phase      PhaseName
		detail     string
	}{
		{name: "checks nothing", check: func(*http.Request, []byte) error { return nil }, key: byID,
			phase: PhaseWebhookTampered, detail: "body changed after signing: HTTP 200, but it changed state"},
		{name: "lets unsigned requests in", check: func(r *http.Request, body []byte) error {
			if r.Header.Get(gate.HeaderSignature) == "" {
				return nil
			}
			return fresh(r, body)
		}, key: byID, phase: PhaseWebhookTampered, detail: "no signature: HTTP 200, but it changed state"},
		{name: "rejects only after running", check: fresh, key: byID, lateReject: true,
			phase: PhaseWebhookTampered, detail: "HTTP 401, but it changed state"},
		{name: "crashes on a bad signature", check: fresh, key: byID, bad: 500,
			phase: PhaseWebhookTampered, detail: "unexpected HTTP 500"},
		{name: "ignores the timestamp", check: signedAt, key: byID,
			phase: PhaseWebhookExpired, detail: "old timestamp: HTTP 200, but it changed state"},
		{name: "allows future timestamps", check: func(r *http.Request, body []byte) error {
			if unix, _ := strconv.ParseInt(r.Header.Get(gate.HeaderTimestamp), 10, 64); unix > time.Now().Unix() {
				return signedAt(r, body)
			}
			return fresh(r, body)
		}, key: byID, phase: PhaseWebhookExpired, detail: "future timestamp: HTTP 200, but it changed state"},
		{name: "has no duplicate check", check: fresh,
			phase: PhaseWebhookDuplicate, detail: "exact replay: HTTP 200, but it changed state"},
		{name: "knows duplicates only by signature", check: fresh,
			key:   func(r *http.Request) string { return r.Header.Get(gate.HeaderSignature) },
			phase: PhaseWebhookDuplicate, detail: "retry with a new signature: HTTP 200, but it changed state"},
		{name: "refuses retries", check: fresh, key: byID, seen: 409,
			phase: PhaseWebhookDuplicate, detail: "retry with a new signature: unexpected HTTP 409"},
		{name: "rejects everything", check: func(*http.Request, []byte) error { return errors.New("no") },
			phase: PhaseWebhookValid, detail: "got HTTP 401, want 2xx"},
		{name: "accepts without effect", check: fresh, key: byID, noEffect: true,
			phase: PhaseWebhookValid, detail: "the probe saw no change"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newWebhookEffects(t)
			seen := map[string]bool{}
			report := runWebhook(t, e, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if tt.lateReject {
					_ = e.run(nil)
				}
				if tt.check(r, body) != nil {
					w.WriteHeader(max(tt.bad, 401))
					return
				}
				if tt.key != nil && seen[tt.key(r)] {
					w.WriteHeader(max(tt.seen, 200))
					return
				}
				if tt.key != nil {
					seen[tt.key(r)] = true
				}
				if !tt.noEffect && !tt.lateReject {
					_ = e.run(nil)
				}
			}))
			if report.AllPassed {
				t.Fatalf("faulty receiver passed:\n%s", report.FormatTable())
			}
			for _, p := range report.Phases {
				switch {
				case p.Phase == tt.phase:
					if p.Status != StatusFail || !strings.Contains(p.Detail, tt.detail) {
						t.Errorf("%s = %s %q, want FAIL with %q", p.Phase, p.Status, p.Detail, tt.detail)
					}
				case tt.phase == PhaseWebhookValid && p.Status != StatusSkip:
					t.Errorf("%s = %s, want SKIP after a failed valid delivery", p.Phase, p.Status)
				}
			}
		})
	}
}

func TestWebhookModeRejectsBadOptions(t *testing.T) {
	t.Setenv(webhookTestEnv, webhookTestSecret)
	t.Setenv("WEBHOOK_TEST_EMPTY", "")
	for _, tt := range []struct{ name, url, probe, env, want string }{
		{"relative URL", "/hooks", "true", webhookTestEnv, "absolute http(s) URL"},
		{"other scheme", "ftp://localhost/x", "true", webhookTestEnv, "absolute http(s) URL"},
		{"no probe", "http://localhost/x", "", webhookTestEnv, "--probe is required"},
		{"no secret", "http://localhost/x", "true", "WEBHOOK_TEST_EMPTY", `"WEBHOOK_TEST_EMPTY" is empty`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Run(context.Background(), Options{Mode: ModeWebhook, WebhookURL: tt.url, ProbeCmd: tt.probe, WebhookSecretEnv: tt.env})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func deliver(h http.Handler, id string, at time.Time, body string) int {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set(HeaderWebhookID, id)
	req.Header.Set(gate.HeaderTimestamp, strconv.FormatInt(at.Unix(), 10))
	req.Header.Set(gate.HeaderSignature, gate.SignPayload([]byte(webhookTestSecret), at.Unix(), []byte(body)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestWebhookHandlerDeliveries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	window := gate.MaxReplaySkewSeconds * time.Second
	calls, fail := 0, false
	h := NewWebhookHandler([]byte(webhookTestSecret), func([]byte) error {
		calls++
		if fail {
			return errors.New("database is down")
		}
		return nil
	}).(*webhookHandler)
	h.now = func() time.Time { return now }

	steps := []struct {
		name      string
		id        string
		at        time.Time
		body      string
		fail      bool
		wait      time.Duration // time that passes before this step
		wantCode  int
		wantCalls int
	}{
		{name: "first delivery", id: "a", at: now, body: "a", wantCode: 200, wantCalls: 1},
		{name: "exact replay", id: "a", at: now, body: "a", wantCode: 200, wantCalls: 1},
		{name: "signed retry", id: "a", at: now.Add(time.Second), body: "a", wantCode: 200, wantCalls: 1},
		{name: "replay under another id", id: "b", at: now, body: "a", wantCode: 409, wantCalls: 1},
		{name: "no id", id: "", at: now, body: "c", wantCode: 400, wantCalls: 1},
		{name: "oldest allowed", id: "d", at: now.Add(-window), body: "d", wantCode: 200, wantCalls: 2},
		{name: "one second too old", id: "e", at: now.Add(-window - time.Second), body: "e", wantCode: 401, wantCalls: 2},
		{name: "newest allowed", id: "f", at: now.Add(window), body: "f", wantCode: 200, wantCalls: 3},
		{name: "one second too new", id: "g", at: now.Add(window + time.Second), body: "g", wantCode: 401, wantCalls: 3},
		{name: "processing fails", id: "h", at: now, body: "h", fail: true, wantCode: 500, wantCalls: 4},
		{name: "retry after a failure runs again", id: "h", at: now, body: "h", wantCode: 200, wantCalls: 5},
		{name: "late retry", id: "a", at: now.Add(webhookRetention), body: "a", wait: webhookRetention, wantCode: 200, wantCalls: 5},
		{name: "forgotten after the retention", id: "a", at: now.Add(webhookRetention + time.Second), body: "a", wait: time.Second, wantCode: 200, wantCalls: 6},
	}
	for _, s := range steps {
		now, fail = now.Add(s.wait), s.fail
		if code := deliver(h, s.id, s.at, s.body); code != s.wantCode || calls != s.wantCalls {
			t.Errorf("%s: HTTP %d after %d calls, want %d after %d", s.name, code, calls, s.wantCode, s.wantCalls)
		}
	}
	if len(h.seen) != 1 {
		t.Errorf("%d deliveries remembered, want only the newest", len(h.seen))
	}
}

func TestWebhookHandlerConcurrentDuplicate(t *testing.T) {
	started, release, first := make(chan struct{}), make(chan struct{}), make(chan int)
	calls := 0
	h := NewWebhookHandler([]byte(webhookTestSecret), func([]byte) error {
		calls++
		close(started)
		<-release
		return nil
	})
	now := time.Now()
	go func() { first <- deliver(h, "a", now, "a") }()
	<-started
	// Not 200: the first delivery can still fail, and then the sender has to retry.
	if code := deliver(h, "a", now, "a"); code != http.StatusConflict {
		t.Errorf("duplicate during processing: HTTP %d, want 409", code)
	}
	close(release)
	if code := <-first; code != http.StatusOK || calls != 1 {
		t.Errorf("first delivery: HTTP %d after %d calls, want 200 after 1", code, calls)
	}
}

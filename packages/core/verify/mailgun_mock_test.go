package verify

import (
	"context"
	"encoding/base64"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/outbox"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	testMailgunKey    = "mg_test_api_key"
	testMailgunDomain = "mg.example.com"
	mailgunOrigin     = "https://{{ .input.api_host }}"
)

// testMailgunBasic is the stored credential: base64("api:<key>").
var testMailgunBasic = base64.StdEncoding.EncodeToString([]byte("api:" + testMailgunKey))

type mailgunMessage struct {
	from, subject, text string
	to                  []string
	idemKey             string
}

type mailgunMock struct {
	mu       sync.Mutex
	accepted []mailgunMessage
	hits     int
	// forceStatus, when non-zero, answers every authenticated POST with this
	// status instead of queueing the message.
	forceStatus int
}

func (m *mailgunMock) snapshot() ([]mailgunMessage, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]mailgunMessage(nil), m.accepted...), m.hits
}

func writeMailgunError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"message":"` + msg + `"}`))
}

// newStrictMailgunMock models POST /v3/{domain}/messages: Basic auth with the
// user "api", a URL-encoded form body with only the fields Sagad sends, and
// Mailgun's 401/404/405/400 error statuses for anything else.
func newStrictMailgunMock(t *testing.T, forceStatus int) (*httptest.Server, *mailgunMock) {
	t.Helper()
	st := &mailgunMock{forceStatus: forceStatus}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.hits++
		st.mu.Unlock()

		user, pass, ok := r.BasicAuth()
		if !ok || user != "api" || pass != testMailgunKey {
			writeMailgunError(w, http.StatusUnauthorized, "Forbidden")
			return
		}
		if r.URL.Path != "/v3/"+testMailgunDomain+"/messages" {
			writeMailgunError(w, http.StatusNotFound, "Domain not found")
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeMailgunError(w, http.StatusMethodNotAllowed, "Method Not Allowed")
			return
		}
		if st.forceStatus != 0 {
			writeMailgunError(w, st.forceStatus, "forced")
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/x-www-form-urlencoded" ||
			r.URL.RawQuery != "" || r.Header.Get("User-Agent") == "" {
			writeMailgunError(w, http.StatusBadRequest, "bad request")
			return
		}
		if err := r.ParseForm(); err != nil {
			writeMailgunError(w, http.StatusBadRequest, "bad form")
			return
		}
		allowed := []string{"from", "to", "subject", "text", "v:sagad_idempotency_key"}
		for k := range r.PostForm {
			if !slices.Contains(allowed, k) {
				writeMailgunError(w, http.StatusBadRequest, "unknown parameter")
				return
			}
		}
		msg := mailgunMessage{
			from:    r.PostForm.Get("from"),
			subject: r.PostForm.Get("subject"),
			text:    r.PostForm.Get("text"),
			to:      r.PostForm["to"],
			idemKey: r.PostForm.Get("v:sagad_idempotency_key"),
		}
		if msg.from == "" || len(msg.to) == 0 || msg.subject == "" || msg.text == "" || msg.idemKey == "" {
			writeMailgunError(w, http.StatusBadRequest, "'from', 'to', 'subject' and 'text' are required")
			return
		}
		st.mu.Lock()
		st.accepted = append(st.accepted, msg)
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"<20270102.1@mg.example.com>","message":"Queued. Thank you."}`))
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func mailgunManifestPath() string {
	return filepath.Join("..", "..", "..", "compensators", "mailgun", "message_send.yaml")
}

func mailgunManifest(t *testing.T) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(mailgunManifestPath())
	if len(errs) > 0 {
		t.Fatalf("mailgun manifest validation failed: %v", errs)
	}
	return m
}

// mailgunManifestWithTarget points the templated region host at the mock.
func mailgunManifestWithTarget(t *testing.T, targetURL string) *ocs.Manifest {
	t.Helper()
	raw, err := os.ReadFile(mailgunManifestPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), mailgunOrigin) {
		t.Fatalf("manifest does not use %s", mailgunOrigin)
	}
	path := filepath.Join(t.TempDir(), "message_send.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), mailgunOrigin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("retargeted mailgun manifest validation failed: %v", errs)
	}
	return m
}

func mailgunInput(text string) map[string]any {
	return map[string]any{
		"api_host": "api.mailgun.net",
		"domain":   testMailgunDomain,
		"from":     "Support <support@mg.example.com>",
		"to":       []any{"alice@example.com", "bob+orders@example.com"},
		"subject":  "Order update & receipt",
		"text":     text,
	}
}

func newMailgunRunner(m *ocs.Manifest) *runner.Runner {
	r := runner.NewRunner(runner.MapSecretProvider{
		Values: map[string]string{m.Spec.CredentialRef: testMailgunBasic},
	})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	return r
}

func TestMailgunManifestContract(t *testing.T) {
	m := mailgunManifest(t)
	if m.Metadata.Name != "mailgun.messages.send" {
		t.Fatalf("unexpected tool name %q", m.Metadata.Name)
	}
	if m.Spec.Driver != ocs.DriverHTTP {
		t.Fatalf("want http driver, got %q", m.Spec.Driver)
	}
	if m.Spec.Reversibility != ocs.ReversibilityDelayedRecall || m.Spec.RecallWindow != "60s" {
		t.Fatalf("want delayed_recall/60s, got %q/%q", m.Spec.Reversibility, m.Spec.RecallWindow)
	}
	if m.Spec.Compensate != nil {
		t.Fatal("a queued email cannot be unsent; compensate must be absent")
	}
	if m.Spec.CredentialRef != "secret://mailgun/basic_auth" {
		t.Fatalf("unexpected credentialRef %q", m.Spec.CredentialRef)
	}
	fwd := m.Spec.Forward
	if fwd == nil || fwd.Method != http.MethodPost || fwd.TimeoutMs <= 0 {
		t.Fatalf("forward must be a POST with an explicit timeoutMs: %+v", fwd)
	}
	if fwd.Headers["Authorization"] != "Basic {{ .secret.value }}" {
		t.Fatalf("forward must use Basic auth, got %q", fwd.Headers["Authorization"])
	}
	for _, status := range []int{400, 401, 405} {
		if !slices.Contains(fwd.DefiniteRejectionStatuses, status) {
			t.Fatalf("HTTP %d must be a definite rejection", status)
		}
	}
	// Mailgun has no idempotency key: a retried 5xx could queue a duplicate.
	if m.Spec.RetryPolicy == nil {
		t.Fatal("retryPolicy must be explicit")
	}
	for _, code := range m.Spec.RetryPolicy.RetryableStatusCodes {
		if code >= 500 {
			t.Fatalf("HTTP %d must not be retried: it may already be queued", code)
		}
	}
	if m.Spec.Audit == nil || m.Spec.Audit.RetentionClass != "pii" {
		t.Fatalf("audit retentionClass must be pii: %+v", m.Spec.Audit)
	}
	for _, f := range []string{"$.headers.Authorization", "$.input.from", "$.input.to", "$.input.subject", "$.input.text", "$.body"} {
		if !slices.Contains(m.Spec.Audit.RedactFields, f) {
			t.Fatalf("redactFields must cover %s: %v", f, m.Spec.Audit.RedactFields)
		}
	}
}

func TestMailgunManifestRejectsBadInput(t *testing.T) {
	m := mailgunManifest(t)
	props, _ := m.Spec.InputSchema["properties"].(map[string]any)
	host, _ := props["api_host"].(map[string]any)
	enum, _ := host["enum"].([]any)
	if len(enum) != 2 || !slices.Contains(enum, any("api.mailgun.net")) || !slices.Contains(enum, any("api.eu.mailgun.net")) {
		t.Fatalf("api_host must be limited to the US and EU hosts, got %v", enum)
	}
	if ap, _ := m.Spec.InputSchema["additionalProperties"].(bool); ap {
		t.Fatal("inputSchema must set additionalProperties: false")
	}
}

func TestStrictWireShapeMockForMailgun(t *testing.T) {
	srv, st := newStrictMailgunMock(t, 0)
	good := url.Values{
		"from":                    {"a@example.com"},
		"to":                      {"b@example.com"},
		"subject":                 {"s"},
		"text":                    {"t"},
		"v:sagad_idempotency_key": {"k1"},
	}.Encode()
	path := "/v3/" + testMailgunDomain + "/messages"
	basic := "Basic " + testMailgunBasic
	form := "application/x-www-form-urlencoded"

	cases := []struct {
		name, method, path, auth, ctype, body string
		want                                  int
	}{
		{"missing_auth", http.MethodPost, path, "", form, good, 401},
		{"bearer_scheme_rejected", http.MethodPost, path, "Bearer " + testMailgunKey, form, good, 401},
		{"wrong_user", http.MethodPost, path, "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+testMailgunKey)), form, good, 401},
		{"wrong_key", http.MethodPost, path, "Basic " + base64.StdEncoding.EncodeToString([]byte("api:nope")), form, good, 401},
		{"unknown_domain", http.MethodPost, "/v3/other.example.com/messages", basic, form, good, 404},
		{"get_not_allowed", http.MethodGet, path, basic, "", "", 405},
		{"put_not_allowed", http.MethodPut, path, basic, form, good, 405},
		{"delete_not_allowed", http.MethodDelete, path, basic, "", "", 405},
		{"json_body_rejected", http.MethodPost, path, basic, "application/json", `{"from":"a@example.com"}`, 400},
		{"unknown_query", http.MethodPost, path + "?x=1", basic, form, good, 400},
		{"unknown_field", http.MethodPost, path, basic, form, good + "&html=%3Cb%3E", 400},
		{"missing_to", http.MethodPost, path, basic, form, "from=a%40example.com&subject=s&text=t&v%3Asagad_idempotency_key=k1", 400},
		{"valid", http.MethodPost, path, basic, form, good, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("User-Agent", "sagad")
			if tc.ctype != "" {
				req.Header.Set("Content-Type", tc.ctype)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("got HTTP %d, want %d", resp.StatusCode, tc.want)
			}
			if tc.want == 405 && resp.Header.Get("Allow") != http.MethodPost {
				t.Fatalf("405 must advertise Allow: POST, got %q", resp.Header.Get("Allow"))
			}
		})
	}
	if sent, _ := st.snapshot(); len(sent) != 1 {
		t.Fatalf("only the valid request may be accepted, got %d", len(sent))
	}
}

// Drives the real manifest through the runner and checks how each Mailgun
// error status is classified and whether it is retried.
func TestMailgunForwardErrorStatuses(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		wantHits    int
		wantDefRej  bool
		wantPermDen bool
	}{
		{"bad_request_is_definite", http.StatusBadRequest, 1, true, false},
		{"unauthorized_is_definite", http.StatusUnauthorized, 1, true, true},
		{"method_not_allowed_is_definite", http.StatusMethodNotAllowed, 1, true, false},
		{"rate_limited_is_retried", http.StatusTooManyRequests, 3, false, false},
		{"server_error_is_not_retried", http.StatusInternalServerError, 1, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, st := newStrictMailgunMock(t, tc.status)
			m := mailgunManifestWithTarget(t, srv.URL)
			r := newMailgunRunner(m).WithSleepFunc(func(context.Context, time.Duration) error { return nil })
			_, err := r.RunForward(context.Background(), m, runner.TemplateContext{
				Input: mailgunInput("hello"),
				Tx:    runner.TxMeta{RunID: "run-1", StepSeq: 1, ForwardIdempotencyKey: "fwd-key-1"},
			})
			if err == nil {
				t.Fatalf("want an error for HTTP %d", tc.status)
			}
			if _, hits := st.snapshot(); hits != tc.wantHits {
				t.Fatalf("want %d attempts, got %d", tc.wantHits, hits)
			}
			if got := errors.Is(err, runner.ErrDefiniteRejection); got != tc.wantDefRej {
				t.Fatalf("ErrDefiniteRejection=%v, want %v: %v", got, tc.wantDefRej, err)
			}
			if got := errors.Is(err, runner.ErrPermissionDenied); got != tc.wantPermDen {
				t.Fatalf("ErrPermissionDenied=%v, want %v: %v", got, tc.wantPermDen, err)
			}
			if !tc.wantDefRej && !errors.Is(err, runner.ErrIndeterminateOutcome) {
				t.Fatalf("a non-definite failure must be indeterminate: %v", err)
			}
			if strings.Contains(err.Error(), testMailgunKey) || strings.Contains(err.Error(), testMailgunBasic) {
				t.Fatalf("credential leaked in error: %v", err)
			}
		})
	}
}

// Drives the real manifest through gateway, outbox worker and rollback.
func TestMailgunOutboxDispatchAndRecall(t *testing.T) {
	cases := []struct {
		name     string
		rollback bool
		wantSent int
	}{
		{"dispatches_once_after_window", false, 1},
		{"rollback_inside_window_sends_nothing", true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, st := newStrictMailgunMock(t, 0)
			m := mailgunManifestWithTarget(t, srv.URL)

			store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "mailgun.db"))
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatalf("MigrateUp: %v", err)
			}
			r := newMailgunRunner(m)
			rec, err := audit.NewChainRecorder([]byte(strings.Repeat("g", 32)))
			if err != nil {
				t.Fatalf("NewChainRecorder: %v", err)
			}
			coord := saga.NewCoordinator(store, rec)
			manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
			// An explicit allow must not bypass the recall window.
			pe, err := policy.NewEngine(&policy.Config{
				APIVersion:    "policy.sagad.io/v1alpha1",
				Version:       "verify",
				DefaultAction: "deny",
				Rules:         []policy.Rule{{ID: "mailgun", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
			}, manifests)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			// Backdate the gateway clock so the held entry is already due for the worker.
			past := time.Now().UTC().Add(-2 * time.Minute)
			exec := gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests).
				WithNowFunc(func() time.Time { return past })

			const text = "line one\nsaid \"hi\" & <bye> 100% = done"
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:         "run-" + tc.name,
				AgentID:       "agent",
				ToolName:      m.Metadata.Name,
				ClientCallKey: "call-1",
				Input:         mailgunInput(text),
			})
			if err != nil {
				t.Fatalf("ExecuteToolCall: %v", err)
			}
			if res.State != saga.StateOutboxHeld {
				t.Fatalf("want outbox held, got %q", res.State)
			}
			if _, hits := st.snapshot(); hits != 0 {
				t.Fatalf("Mailgun was called before the window elapsed: %d", hits)
			}

			if tc.rollback {
				if _, err := exec.RollbackRun(ctx, res.RunID, "operator", "recall"); err != nil {
					t.Fatalf("RollbackRun: %v", err)
				}
			}
			w := outbox.NewWorker(outbox.Config{WorkerID: "test"}, store, coord, r, manifests)
			for range 2 {
				if err := w.PollOnce(ctx); err != nil {
					t.Fatalf("PollOnce: %v", err)
				}
			}

			sent, hits := st.snapshot()
			if len(sent) != tc.wantSent || hits != tc.wantSent {
				t.Fatalf("want %d sends, got %d (hits %d)", tc.wantSent, len(sent), hits)
			}
			if tc.wantSent == 1 {
				got := sent[0]
				if got.text != text || got.subject != "Order update & receipt" ||
					got.from != "Support <support@mg.example.com>" ||
					!slices.Equal(got.to, []string{"alice@example.com", "bob+orders@example.com"}) ||
					got.idemKey == "" {
					t.Fatalf("bad wire payload: %+v", got)
				}
			}
		})
	}
}

func TestMailgunAuditRedaction(t *testing.T) {
	m := mailgunManifest(t)
	const secretText = "your reset code is 483920"
	raw := []byte(`{"headers":{"authorization":"Basic ` + testMailgunBasic + `","Content-Type":"application/x-www-form-urlencoded"},` +
		`"input":{"api_host":"api.mailgun.net","domain":"mg.example.com","from":"support@mg.example.com",` +
		`"to":["alice@example.com"],"subject":"Password reset","text":"` + secretText + `"},` +
		`"body":"from=support%40mg.example.com&to=alice%40example.com"}`)

	redacted, err := audit.RedactPayload(raw, m.Spec.Audit.RedactFields)
	if err != nil {
		t.Fatalf("RedactPayload: %v", err)
	}
	out := string(audit.ScrubSecrets(redacted))
	for _, leak := range []string{testMailgunBasic, "alice@example.com", "alice%40example.com", "support@mg.example.com", "Password reset", secretText} {
		if strings.Contains(out, leak) {
			t.Fatalf("%q leaked into the audit payload: %s", leak, out)
		}
	}
	// Routing fields stay readable so operators can still trace the step.
	for _, keep := range []string{"api.mailgun.net", "mg.example.com", "application/x-www-form-urlencoded"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("%q should survive redaction: %s", keep, out)
		}
	}
}

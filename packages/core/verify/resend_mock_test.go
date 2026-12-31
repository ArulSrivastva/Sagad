package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

const testResendKey = "re_test_key"

type resendMock struct {
	mu       sync.Mutex
	accepted []map[string]any
	idemKeys []string
}

func (m *resendMock) sent() ([]map[string]any, []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]map[string]any(nil), m.accepted...), append([]string(nil), m.idemKeys...)
}

func newStrictResendMock(t *testing.T) (*httptest.Server, *resendMock) {
	t.Helper()
	st := &resendMock{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testResendKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/emails" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Idempotency-Key") == "" || r.Header.Get("User-Agent") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body struct {
			From    string   `json:"from"`
			To      []string `json:"to"`
			Subject string   `json:"subject"`
			Text    string   `json:"text"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil || body.From == "" || len(body.To) == 0 ||
			body.Subject == "" || body.Text == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		st.mu.Lock()
		st.accepted = append(st.accepted, map[string]any{"subject": body.Subject, "text": body.Text})
		st.idemKeys = append(st.idemKeys, r.Header.Get("Idempotency-Key"))
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "49a3999c-0ce1-4ea6-ab68-afcd6dc2e794"})
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func resendManifest(t *testing.T) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(filepath.Join("..", "..", "..", "compensators", "resend", "email_send.yaml"))
	if len(errs) > 0 {
		t.Fatalf("resend manifest validation failed: %v", errs)
	}
	return m
}

func TestResendManifestContract(t *testing.T) {
	m := resendManifest(t)
	if m.Metadata.Name != "resend.emails.send" {
		t.Fatalf("unexpected tool name %q", m.Metadata.Name)
	}
	if m.Spec.Reversibility != ocs.ReversibilityDelayedRecall || m.Spec.RecallWindow != "60s" {
		t.Fatalf("want delayed_recall/60s, got %q/%q", m.Spec.Reversibility, m.Spec.RecallWindow)
	}
	if m.Spec.Compensate != nil {
		t.Fatal("a sent email cannot be unsent; compensate must be absent")
	}
	if m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatal("forward needs timeoutMs")
	}
	if m.Spec.Audit == nil || len(m.Spec.Audit.RedactFields) != 1 ||
		m.Spec.Audit.RedactFields[0] != "$.headers.Authorization" {
		t.Fatalf("Authorization must be redacted: %+v", m.Spec.Audit)
	}
}

func TestStrictWireShapeMockForResend(t *testing.T) {
	srv, st := newStrictResendMock(t)
	const good = `{"from":"a@example.com","to":["b@example.com"],"subject":"s","text":"t"}`
	auth := "Bearer " + testResendKey

	cases := []struct {
		name, method, path, auth, body string
		want                           int
	}{
		{"missing_auth", http.MethodPost, "/emails", "", good, 401},
		{"wrong_key", http.MethodPost, "/emails", "Bearer nope", good, 401},
		{"get_rejected", http.MethodGet, "/emails", auth, "", 400},
		{"delete_rejected", http.MethodDelete, "/emails", auth, "", 400},
		{"unknown_query", http.MethodPost, "/emails?x=1", auth, good, 400},
		{"unknown_field", http.MethodPost, "/emails", auth, `{"from":"a@example.com","extra":1}`, 400},
		{"valid", http.MethodPost, "/emails", auth, good, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "k1")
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
		})
	}
	if sent, _ := st.sent(); len(sent) != 1 {
		t.Fatalf("only the valid request may be accepted, got %d", len(sent))
	}
}

// Drives the real manifest through gateway, outbox worker and rollback.
func TestResendOutboxDispatchAndRecall(t *testing.T) {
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
			srv, st := newStrictResendMock(t)
			m := cloneManifestWithTarget(resendManifest(t), srv.URL)

			store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "resend.db"))
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatalf("MigrateUp: %v", err)
			}
			r := runner.NewRunner(runner.MapSecretProvider{
				Values: map[string]string{m.Spec.CredentialRef: testResendKey},
			})
			r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
			rec, err := audit.NewChainRecorder([]byte(strings.Repeat("r", 32)))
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
				Rules:         []policy.Rule{{ID: "resend", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
			}, manifests)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			// Backdate the gateway clock so the held entry is already due for the worker.
			past := time.Now().UTC().Add(-2 * time.Minute)
			exec := gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests).
				WithNowFunc(func() time.Time { return past })

			const text = "line one\nsaid \"hi\" & <bye>"
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID:         "run-" + tc.name,
				AgentID:       "agent",
				ToolName:      m.Metadata.Name,
				ClientCallKey: "call-1",
				Input: map[string]any{
					"from":    "a@example.com",
					"to":      []any{"b@example.com"},
					"subject": "Order update",
					"text":    text,
				},
			})
			if err != nil {
				t.Fatalf("ExecuteToolCall: %v", err)
			}
			if res.State != saga.StateOutboxHeld {
				t.Fatalf("want outbox held, got %q", res.State)
			}
			if sent, _ := st.sent(); len(sent) != 0 {
				t.Fatalf("sent before the window elapsed: %d", len(sent))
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

			sent, keys := st.sent()
			if len(sent) != tc.wantSent {
				t.Fatalf("want %d sends, got %d", tc.wantSent, len(sent))
			}
			if tc.wantSent == 1 && (sent[0]["text"] != text || keys[0] == "") {
				t.Fatalf("bad wire payload: %v keys=%v", sent[0], keys)
			}
		})
	}
}

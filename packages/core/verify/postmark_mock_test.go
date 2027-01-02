package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

const testPostmarkToken = "postmark-test-token" //nolint:gosec // G101: synthetic test value

type postmarkMock struct {
	mu       sync.Mutex
	calls    int
	accepted []map[string]string
	status   int // when non-zero, authenticated requests get this status
}

func (m *postmarkMock) seen() (int, []map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls, append([]map[string]string(nil), m.accepted...)
}

func newStrictPostmarkMock(t *testing.T, status int) (*httptest.Server, *postmarkMock) {
	t.Helper()
	st := &postmarkMock{status: status}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Postmark-Server-Token") != testPostmarkToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/email" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 4 ||
			body["From"] == "" || body["To"] == "" || body["Subject"] == "" || body["TextBody"] == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		st.mu.Lock()
		defer st.mu.Unlock()
		st.calls++
		if st.status != 0 {
			w.WriteHeader(st.status)
			return
		}
		st.accepted = append(st.accepted, body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"To": body["To"], "SubmittedAt": "2027-01-01T00:00:00Z",
			"MessageID": "0a129aee-e1cd-480d-b08d-4f48548ff48d", "ErrorCode": 0, "Message": "OK",
		})
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func postmarkManifest(t *testing.T) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(filepath.Join("..", "..", "..", "compensators", "postmark", "email_send.yaml"))
	if len(errs) > 0 {
		t.Fatalf("postmark manifest validation failed: %v", errs)
	}
	return m
}

func TestPostmarkManifestContract(t *testing.T) {
	m := postmarkManifest(t)
	if m.Spec.Reversibility != ocs.ReversibilityDelayedRecall || m.Spec.RecallWindow != "60s" {
		t.Fatalf("want delayed_recall/60s, got %q/%q", m.Spec.Reversibility, m.Spec.RecallWindow)
	}
	if m.Spec.Compensate != nil {
		t.Fatal("a sent email cannot be unsent; compensate must be absent")
	}
	if m.Spec.Forward.TimeoutMs <= 0 {
		t.Fatal("forward needs timeoutMs")
	}
	if m.Spec.RetryPolicy == nil || m.Spec.RetryPolicy.MaxAttempts != 1 {
		t.Fatal("sends must not be retried: Postmark has no idempotency key")
	}
	if m.Spec.Audit == nil {
		t.Fatal("audit block missing")
	}
	for _, want := range []string{
		"$.headers.X-Postmark-Server-Token", "$.input.from", "$.input.to",
		"$.input.subject", "$.input.text",
	} {
		if !slices.Contains(m.Spec.Audit.RedactFields, want) {
			t.Errorf("redactFields is missing %s", want)
		}
	}
}

func TestStrictWireShapeMockForPostmark(t *testing.T) {
	srv, st := newStrictPostmarkMock(t, 0)
	const good = `{"From":"a@example.com","To":"b@example.com","Subject":"s","TextBody":"t"}`
	cases := []struct {
		name, method, path, token, body string
		want                            int
	}{
		{"missing_token", http.MethodPost, "/email", "", good, 401},
		{"wrong_token", http.MethodPost, "/email", "nope", good, 401},
		{"wrong_path", http.MethodPost, "/emails", testPostmarkToken, good, 404},
		{"get_rejected", http.MethodGet, "/email", testPostmarkToken, "", 400},
		{"unknown_query", http.MethodPost, "/email?x=1", testPostmarkToken, good, 400},
		{"missing_field", http.MethodPost, "/email", testPostmarkToken, `{"From":"a@example.com"}`, 422},
		{"valid", http.MethodPost, "/email", testPostmarkToken, good, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			if tc.token != "" {
				req.Header.Set("X-Postmark-Server-Token", tc.token)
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
	if _, sent := st.seen(); len(sent) != 1 {
		t.Fatalf("only the valid request may be accepted, got %d", len(sent))
	}
}

// Drives the real manifest through gateway, outbox worker and rollback.
func TestPostmarkOutboxDispatchAndRecall(t *testing.T) {
	cases := []struct {
		name     string
		rollback bool
		status   int
		wantCall int
		wantSent int
	}{
		{"dispatches_once_after_window", false, 0, 1, 1},
		{"rollback_inside_window_sends_nothing", true, 0, 0, 0},
		{"server_error_is_not_retried", false, http.StatusInternalServerError, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, st := newStrictPostmarkMock(t, tc.status)
			m := cloneManifestWithTarget(postmarkManifest(t), srv.URL)

			store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "postmark.db"))
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatalf("MigrateUp: %v", err)
			}
			r := runner.NewRunner(runner.MapSecretProvider{
				Values: map[string]string{m.Spec.CredentialRef: testPostmarkToken},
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
				Rules:         []policy.Rule{{ID: "postmark", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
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
					"to":      "b@example.com",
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
			if calls, _ := st.seen(); calls != 0 {
				t.Fatalf("sent before the window elapsed: %d", calls)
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

			calls, sent := st.seen()
			if calls != tc.wantCall || len(sent) != tc.wantSent {
				t.Fatalf("calls=%d sent=%d, want %d/%d", calls, len(sent), tc.wantCall, tc.wantSent)
			}
			if tc.wantSent == 1 && sent[0]["TextBody"] != text {
				t.Fatalf("bad wire payload: %v", sent[0])
			}
			if tc.status != 0 {
				var step *ledger.Step
				if err := store.WithTx(ctx, func(tx ledger.Tx) error {
					var txErr error
					step, txErr = tx.GetStep(ctx, res.RunID, res.StepSeq)
					return txErr
				}); err != nil {
					t.Fatalf("GetStep: %v", err)
				}
				if saga.StepState(step.State) != saga.StateUnknown {
					t.Fatalf("ambiguous send must be UNKNOWN, got %q", step.State)
				}
			}
		})
	}
}

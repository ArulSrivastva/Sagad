package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

const (
	chargebeeOrigin = "https://{{ .input.site }}.chargebee.com"
	chargebeeSecret = "bW9jay1jaGFyZ2ViZWUta2V5Og==" //nolint:gosec // Test fixture: "mock-chargebee-key:".
	chargebeeTool   = "chargebee.subscriptions.pause"
	chargebeePath   = "/api/v2/subscriptions/sub_42"
	chargebeePause  = "pause_option=immediately&unbilled_charges_handling=no_action"
	chargebeeResume = "resume_option=immediately&charges_handling=add_to_unbilled_charges&unpaid_invoices_handling=no_action"
)

func chargebeeInput() map[string]any {
	return map[string]any{"site": "acme-test", "subscription_id": "sub_42"}
}

// chargebeeMock holds the one value the connector changes, and the calls it got.
type chargebeeMock struct {
	mu    sync.Mutex
	value any
	calls []string
	// pausedAt is the pause_date. A later pause has a later one.
	pausedAt int64
	replies  map[string][]byte
}

func (s *chargebeeMock) snapshot() (any, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.value, slices.Clone(s.calls)
}

func (s *chargebeeMock) set(value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = value
	s.pausedAt++
}

func newStrictChargebeeMock(t *testing.T, initial any) (*httptest.Server, *chargebeeMock) {
	t.Helper()
	state := &chargebeeMock{value: initial, pausedAt: 1798862400, replies: map[string][]byte{}}
	actions := map[string]struct {
		form, from, to string
	}{
		"pause":  {chargebeePause, "active", "paused"},
		"resume": {chargebeeResume, "paused", "active"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		name, isAction := strings.CutPrefix(r.URL.Path, chargebeePath+"/")
		if !isAction {
			name = r.Method
		}
		state.calls = append(state.calls, name)

		if user, password, ok := r.BasicAuth(); !ok || user != "mock-chargebee-key" || password != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		action, known := actions[name]
		if r.URL.RawQuery != "" || (isAction && !known) || (!isAction && r.URL.Path != chargebeePath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if !isAction {
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = w.Write(state.body())
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		key := r.Header.Get("chargebee-idempotency-key")
		want, _ := url.ParseQuery(action.form)
		if key == "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
			r.ParseForm() != nil || r.PostForm.Encode() != want.Encode() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if reply, seen := state.replies[key]; seen {
			_, _ = w.Write(reply)
			return
		}
		if state.value != action.from {
			w.WriteHeader(http.StatusConflict)
			return
		}
		state.value = action.to
		state.pausedAt++
		state.replies[key] = state.body()
		_, _ = w.Write(state.replies[key])
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

func (s *chargebeeMock) body() []byte {
	subscription := map[string]any{"id": "sub_42", "status": s.value}
	if s.value == "paused" {
		subscription["pause_date"] = s.pausedAt
	}
	raw, _ := json.Marshal(map[string]any{"subscription": subscription})
	return raw
}

func chargebeeManifest(t *testing.T, targetURL string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "compensators", "chargebee", "subscription_pause.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), chargebeeOrigin) {
		t.Fatalf("manifest does not use %s", chargebeeOrigin)
	}
	path := filepath.Join(t.TempDir(), "subscription_pause.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), chargebeeOrigin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	return path
}

func newChargebeeRuntime(t *testing.T, targetURL string) (*ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(chargebeeManifest(t, targetURL))
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "chargebee.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: chargebeeSecret}})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "chargebee", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	return store, gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests)
}

func TestStrictWireShapeMockForChargebee(t *testing.T) {
	auth := "Basic " + chargebeeSecret
	for _, tc := range []struct {
		name, method, path, secret, contentType, body string
		want                                          int
	}{
		{"missing_auth", "GET", chargebeePath, "", "", "", 401},
		{"bearer_auth", "GET", chargebeePath, "Bearer " + chargebeeSecret, "", "", 401},
		{"unknown_subscription", "GET", "/api/v2/subscriptions/other", auth, "", "", 404},
		{"unknown_action", "POST", chargebeePath + "/cancel", auth, "", "", 404},
		{"wrong_method", "GET", chargebeePath + "/pause", auth, "", "", 405},
		{"json_body", "POST", chargebeePath + "/pause", auth, "application/json", `{"pause_option":"immediately"}`, 400},
		{"wrong_option", "POST", chargebeePath + "/pause", auth, "application/x-www-form-urlencoded", "pause_option=end_of_term", 400},
		{"missing_idempotency_key", "POST", chargebeePath + "/pause", auth, "application/x-www-form-urlencoded", chargebeePause, 400},
		{"resume_when_active", "POST", chargebeePath + "/resume", auth, "application/x-www-form-urlencoded", chargebeeResume, 409},
		{"get_subscription", "GET", chargebeePath, auth, "", "", 200},
		{"pause_subscription", "POST", chargebeePath + "/pause", auth, "application/x-www-form-urlencoded", chargebeePause, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newStrictChargebeeMock(t, "active")
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.secret != "" {
				req.Header.Set("Authorization", tc.secret)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.method == http.MethodPost && tc.name != "missing_idempotency_key" {
				req.Header.Set("chargebee-idempotency-key", "key-1")
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("got HTTP %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestChargebeeRollbackAndDrift(t *testing.T) {
	for _, tc := range []struct {
		name       string
		external   func(*chargebeeMock)
		wantStatus saga.RunStatus
		wantDLQ    int32
		wantValue  any
		wantCalls  []string
	}{
		{"resumes", func(*chargebeeMock) {}, saga.RunCompensated, 0, "active", []string{"GET", "GET", "pause", "GET", "resume"}},
		{"keeps_external_cancel", func(m *chargebeeMock) { m.set("cancelled") }, saga.RunPartiallyCompensated, 1, "cancelled", []string{"GET", "GET", "pause", "GET"}},
		{"keeps_second_pause", func(m *chargebeeMock) { m.set("active"); m.set("paused") }, saga.RunPartiallyCompensated, 1, "paused", []string{"GET", "GET", "pause", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock := newStrictChargebeeMock(t, "active")
			store, exec := newChargebeeRuntime(t, srv.URL)
			ctx := context.Background()
			runID := "chargebee-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: runID, AgentID: "verifier", ToolName: chargebeeTool, Input: chargebeeInput(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			if value, calls := mock.snapshot(); value != any("paused") || !slices.Equal(calls, []string{"GET", "GET", "pause"}) {
				t.Fatalf("unexpected forward: value=%v calls=%v", value, calls)
			}
			tc.external(mock)

			rb, err := exec.RollbackRun(ctx, runID, "verifier", "test rollback")
			if err != nil {
				t.Fatal(err)
			}
			if rb.Status != string(tc.wantStatus) || rb.DlqCount != tc.wantDLQ {
				t.Fatalf("unexpected rollback result: %+v", rb)
			}
			if value, calls := mock.snapshot(); value != tc.wantValue || !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("unexpected rollback: value=%v calls=%v", value, calls)
			}

			var events []*ledger.AuditEvent
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				var txErr error
				events, txErr = tx.ListAuditEvents(ctx, runID)
				return txErr
			}); err != nil {
				t.Fatal(err)
			}
			if len(events) == 0 {
				t.Fatal("expected audit events")
			}
			for _, ev := range events {
				if strings.Contains(string(ev.PayloadJSON), chargebeeSecret) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

// A write must never be sent when the prior state cannot be restored later.
func TestChargebeeRefusesUnrestorableState(t *testing.T) {
	for name, initial := range map[string]any{
		"non_renewing": "non_renewing",
		"in_trial":     "in_trial",
		"paused":       "paused",
		"cancelled":    "cancelled",
		"null_status":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			srv, mock := newStrictChargebeeMock(t, initial)
			_, exec := newChargebeeRuntime(t, srv.URL)
			if res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID: "chargebee-unrestorable", AgentID: "verifier", ToolName: chargebeeTool, Input: chargebeeInput(),
			}); err == nil {
				t.Fatalf("expected a refusal, got %+v", res)
			}
			if value, calls := mock.snapshot(); value != initial || slices.Contains(calls, "pause") {
				t.Fatalf("unsafe write: value=%v calls=%v", value, calls)
			}
		})
	}
}

func TestChargebeeFaultMatrix(t *testing.T) {
	t.Setenv("SAGAD_SECRET_CHARGEBEE_BASIC_AUTH", chargebeeSecret)
	srv, _ := newStrictChargebeeMock(t, "active")
	rep, err := Run(context.Background(), Options{
		Mode:         ModeManifest,
		ManifestPath: chargebeeManifest(t, srv.URL),
		TargetURL:    srv.URL,
		Input:        chargebeeInput(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// The timeout phase ends in the DLQ and leaves its write in place, so the
	// phases after it do not start from a clean target in this mock.
	for _, want := range []PhaseName{PhaseHappyPathRoundtrip, PhaseClientRetryDedup, PhaseMidForwardTimeout} {
		if !slices.ContainsFunc(rep.Phases, func(p PhaseResult) bool { return p.Phase == want && p.Status == StatusPass }) {
			t.Fatalf("%s did not pass:\n%s", want, rep.FormatTable())
		}
	}
}

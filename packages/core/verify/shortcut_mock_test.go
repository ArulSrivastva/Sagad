package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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
	shortcutOrigin   = "https://api.app.shortcut.com"
	shortcutSecret   = "mock-shortcut-token" //nolint:gosec // Test fixture.
	shortcutTool     = "shortcut.stories.update_state"
	shortcutPath     = "/api/v3/stories/4321"
	shortcutOldState = int64(500000011)
	shortcutNewState = int64(500000012)
	shortcutOther    = int64(500000013)
)

func shortcutInput() map[string]any {
	return map[string]any{"story_id": "4321", "workflow_state_id": shortcutNewState}
}

// shortcutMock holds the one value the connector changes, and the calls it got.
type shortcutMock struct {
	mu    sync.Mutex
	value any
	calls []string
}

func (s *shortcutMock) snapshot() (any, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.value, slices.Clone(s.calls)
}

func (s *shortcutMock) set(value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = value
}

func newStrictShortcutMock(t *testing.T, initial any) (*httptest.Server, *shortcutMock) {
	t.Helper()
	state := &shortcutMock{value: initial}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Shortcut-Token") != shortcutSecret || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != shortcutPath || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
		case http.MethodPut:
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload struct {
				StateID int64 `json:"workflow_state_id"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if dec.Decode(&payload) != nil || dec.Decode(new(any)) != io.EOF {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !slices.Contains([]int64{shortcutOldState, shortcutNewState, shortcutOther}, payload.StateID) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			state.value = payload.StateID
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 4321, "workflow_state_id": state.value})
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

func shortcutManifest(t *testing.T, targetURL string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "compensators", "shortcut", "story_state_update.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), shortcutOrigin) {
		t.Fatalf("manifest does not use %s", shortcutOrigin)
	}
	path := filepath.Join(t.TempDir(), "story_state_update.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), shortcutOrigin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	return path
}

func newShortcutRuntime(t *testing.T, targetURL string) (*ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(shortcutManifest(t, targetURL))
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "shortcut.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: shortcutSecret}})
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
		Rules:         []policy.Rule{{ID: "shortcut", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	return store, gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests)
}

func TestStrictWireShapeMockForShortcut(t *testing.T) {

	for _, tc := range []struct {
		name, method, path, secret, contentType, body string
		want                                          int
	}{
		{"missing_token", "GET", shortcutPath, "", "", "", 401},
		{"wrong_token", "GET", shortcutPath, "wrong", "", "", 401},
		{"unknown_story", "GET", "/api/v3/stories/1", shortcutSecret, "", "", 404},
		{"wrong_method", "POST", shortcutPath, shortcutSecret, "application/json", "{}", 405},
		{"missing_content_type", "PUT", shortcutPath, shortcutSecret, "", `{"workflow_state_id":500000012}`, 400},
		{"state_as_text", "PUT", shortcutPath, shortcutSecret, "application/json", `{"workflow_state_id":"500000012"}`, 400},
		{"unknown_field", "PUT", shortcutPath, shortcutSecret, "application/json", `{"state":500000012}`, 400},
		{"unknown_state", "PUT", shortcutPath, shortcutSecret, "application/json", `{"workflow_state_id":7}`, 422},
		{"get_story", "GET", shortcutPath, shortcutSecret, "", "", 200},
		{"move_story", "PUT", shortcutPath, shortcutSecret, "application/json", `{"workflow_state_id":500000012}`, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newStrictShortcutMock(t, shortcutOldState)
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.secret != "" {
				req.Header.Set("Shortcut-Token", tc.secret)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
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

func TestShortcutRollbackAndDrift(t *testing.T) {
	for _, tc := range []struct {
		name       string
		external   func(*shortcutMock)
		wantStatus saga.RunStatus
		wantDLQ    int32
		wantValue  any
		wantCalls  []string
	}{
		{"restores_prior_state", func(*shortcutMock) {}, saga.RunCompensated, 0, shortcutOldState, []string{"GET", "PUT", "GET", "PUT"}},
		{"keeps_external_move", func(m *shortcutMock) { m.set(shortcutOther) }, saga.RunPartiallyCompensated, 1, shortcutOther, []string{"GET", "PUT", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock := newStrictShortcutMock(t, shortcutOldState)
			store, exec := newShortcutRuntime(t, srv.URL)
			ctx := context.Background()
			runID := "shortcut-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: runID, AgentID: "verifier", ToolName: shortcutTool, Input: shortcutInput(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			if value, calls := mock.snapshot(); value != any(shortcutNewState) || !slices.Equal(calls, []string{"GET", "PUT"}) {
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
				if strings.Contains(string(ev.PayloadJSON), shortcutSecret) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

// A write must never be sent when the prior state cannot be restored later.
func TestShortcutRefusesUnrestorableState(t *testing.T) {
	for name, initial := range map[string]any{
		"null_state":  nil,
		"false_state": false,
		"empty_state": "",
	} {
		t.Run(name, func(t *testing.T) {
			srv, mock := newStrictShortcutMock(t, initial)
			_, exec := newShortcutRuntime(t, srv.URL)
			if res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID: "shortcut-unrestorable", AgentID: "verifier", ToolName: shortcutTool, Input: shortcutInput(),
			}); err == nil {
				t.Fatalf("expected a refusal, got %+v", res)
			}
			if value, calls := mock.snapshot(); value != initial || slices.Contains(calls, "PUT") {
				t.Fatalf("unsafe write: value=%v calls=%v", value, calls)
			}
		})
	}
}

func TestShortcutFaultMatrix(t *testing.T) {
	t.Setenv("SAGAD_SECRET_SHORTCUT_API_TOKEN", shortcutSecret)
	srv, _ := newStrictShortcutMock(t, shortcutOldState)
	rep, err := Run(context.Background(), Options{
		Mode:         ModeManifest,
		ManifestPath: shortcutManifest(t, srv.URL),
		TargetURL:    srv.URL,
		Input:        shortcutInput(),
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

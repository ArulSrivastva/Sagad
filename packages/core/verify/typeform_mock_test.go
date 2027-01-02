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
	typeformOrigin   = "https://api.typeform.com"
	typeformSecret   = "mock-typeform-key" //nolint:gosec // Test fixture.
	typeformTool     = "typeform.form.update_title"
	typeformPath     = "/forms/AbC123"
	typeformOldTitle = `Zoë "Zo"`
	typeformNewTitle = `Ada \ <Lovelace>`
)

func typeformInput() map[string]any {
	return map[string]any{"form_id": "AbC123", "title": typeformNewTitle}
}

// typeformMock holds the one value the connector changes, and the calls it got.
type typeformNullTitle struct{}

type typeformMock struct {
	mu    sync.Mutex
	value any
	calls []string
}

func (s *typeformMock) snapshot() (any, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.value, slices.Clone(s.calls)
}

func (s *typeformMock) set(value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = value
}

func newStrictTypeformMock(t *testing.T, initial any) (*httptest.Server, *typeformMock) {
	t.Helper()
	state := &typeformMock{value: initial}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.calls = append(state.calls, r.Method)

		if r.Header.Get("Authorization") != "Bearer "+typeformSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.RequestURI() != typeformPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if body, err := io.ReadAll(r.Body); err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			form := map[string]any{
				"id":       "AbC123",
				"settings": map[string]any{"language": "en"},
			}
			if _, explicitNull := state.value.(typeformNullTitle); explicitNull {
				form["title"] = nil
			} else if state.value != nil {
				form["title"] = state.value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(form)

		case http.MethodPatch:
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload []struct {
				Op    string  `json:"op"`
				Path  string  `json:"path"`
				Value *string `json:"value"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if dec.Decode(&payload) != nil ||
				dec.Decode(new(any)) != io.EOF ||
				len(payload) != 1 ||
				payload[0].Op != "replace" ||
				payload[0].Path != "/title" ||
				payload[0].Value == nil ||
				*payload[0].Value == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.value = *payload[0].Value
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

func typeformManifest(t *testing.T, targetURL string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "compensators", "typeform", "form_title_update.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), typeformOrigin) {
		t.Fatalf("manifest does not use %s", typeformOrigin)
	}
	path := filepath.Join(t.TempDir(), "form_title_update.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), typeformOrigin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	return path
}

func newTypeformRuntime(t *testing.T, targetURL string) (*ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(typeformManifest(t, targetURL))
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "typeform.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: typeformSecret}})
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
		Rules:         []policy.Rule{{ID: "typeform", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	return store, gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests)
}

func TestStrictWireShapeMockForTypeform(t *testing.T) {

	for _, tc := range []struct {
		name, method, path, secret, contentType, body string
		want                                          int
	}{
		{"missing_token", "GET", typeformPath, "", "", "", 401},
		{"wrong_token", "GET", typeformPath, "wrong", "", "", 401},
		{"unknown_form", "GET", "/forms/unknown", typeformSecret, "", "", 404},
		{"unexpected_query", "GET", typeformPath + "?extra=1", typeformSecret, "", "", 404},
		{"wrong_method", "PUT", typeformPath, typeformSecret, "application/json", "{}", 405},
		{"missing_content_type", "PATCH", typeformPath, typeformSecret, "", `[{"op":"replace","path":"/title","value":"Ada"}]`, 400},
		{"object_not_array", "PATCH", typeformPath, typeformSecret, "application/json", `{"op":"replace","path":"/title","value":"Ada"}`, 400},
		{"wrong_operation", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"remove","path":"/title","value":"Ada"}]`, 400},
		{"wrong_path", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/settings","value":"Ada"}]`, 400},
		{"missing_value", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title"}]`, 400},
		{"null_value", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":null}]`, 400},
		{"numeric_value", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":42}]`, 400},
		{"empty_title", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":""}]`, 400},
		{"boolean_title", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":true}]`, 400},
		{"malformed_json", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":`, 400},
		{"null_patch", "PATCH", typeformPath, typeformSecret, "application/json", `null`, 400},
		{"empty_patch", "PATCH", typeformPath, typeformSecret, "application/json", `[]`, 400},
		{"extra_field", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":"Ada","extra":true}]`, 400},
		{"multiple_operations", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":"Ada"},{"op":"replace","path":"/title","value":"Eve"}]`, 400},
		{"trailing_json", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":"Ada"}]{}`, 400},
		{"get_form", "GET", typeformPath, typeformSecret, "", "", 200},
		{"update_title", "PATCH", typeformPath, typeformSecret, "application/json", `[{"op":"replace","path":"/title","value":"Ada"}]`, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newStrictTypeformMock(t, typeformOldTitle)
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.secret != "" {
				req.Header.Set("Authorization", "Bearer "+tc.secret)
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

func TestTypeformRollbackAndDrift(t *testing.T) {
	for _, tc := range []struct {
		name       string
		external   func(*typeformMock)
		wantStatus saga.RunStatus
		wantDLQ    int32
		wantValue  any
		wantCalls  []string
	}{
		{"restores_prior_title", func(*typeformMock) {}, saga.RunCompensated, 0, typeformOldTitle, []string{"GET", "PATCH", "GET", "PATCH"}},
		{"keeps_external_change", func(m *typeformMock) { m.set("Eve") }, saga.RunPartiallyCompensated, 1, "Eve", []string{"GET", "PATCH", "GET"}},
		{"keeps_external_removal", func(m *typeformMock) { m.set(nil) }, saga.RunPartiallyCompensated, 1, nil, []string{"GET", "PATCH", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock := newStrictTypeformMock(t, typeformOldTitle)
			store, exec := newTypeformRuntime(t, srv.URL)
			ctx := context.Background()
			runID := "typeform-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: runID, AgentID: "verifier", ToolName: typeformTool, Input: typeformInput(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			if value, calls := mock.snapshot(); value != any(typeformNewTitle) || !slices.Equal(calls, []string{"GET", "PATCH"}) {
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
				if strings.Contains(string(ev.PayloadJSON), typeformSecret) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

// A write must never be sent when the prior state cannot be restored later.
func TestTypeformRefusesUnrestorableState(t *testing.T) {
	for name, initial := range map[string]any{
		"never_set":     nil,
		"explicit_null": typeformNullTitle{},
		"empty":         "",
		"number":        float64(7),
		"boolean":       false,
	} {
		t.Run(name, func(t *testing.T) {
			srv, mock := newStrictTypeformMock(t, initial)
			_, exec := newTypeformRuntime(t, srv.URL)
			if res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID: "typeform-unrestorable", AgentID: "verifier", ToolName: typeformTool, Input: typeformInput(),
			}); err == nil {
				t.Fatalf("expected a refusal, got %+v", res)
			}
			if value, calls := mock.snapshot(); value != initial || slices.Contains(calls, "PATCH") {
				t.Fatalf("unsafe write: value=%v calls=%v", value, calls)
			}
		})
	}
}

func TestTypeformFaultMatrix(t *testing.T) {
	t.Setenv("SAGAD_SECRET_TYPEFORM_API_TOKEN", typeformSecret)
	srv, _ := newStrictTypeformMock(t, typeformOldTitle)
	rep, err := Run(context.Background(), Options{
		Mode:         ModeManifest,
		ManifestPath: typeformManifest(t, srv.URL),
		TargetURL:    srv.URL,
		Input:        typeformInput(),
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

func TestTypeformRejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input map[string]any
	}{
		{"missing_title", map[string]any{"form_id": "AbC123"}},
		{"empty_title", map[string]any{"form_id": "AbC123", "title": ""}},
		{"numeric_title", map[string]any{"form_id": "AbC123", "title": 42}},
		{"missing_form_id", map[string]any{"title": "Updated"}},
		{"unsafe_form_id", map[string]any{"form_id": "../other", "title": "Updated"}},
		{"unexpected_property", map[string]any{"form_id": "AbC123", "title": "Updated", "extra": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock := newStrictTypeformMock(t, typeformOldTitle)
			_, exec := newTypeformRuntime(t, srv.URL)

			res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID:    "typeform-invalid-" + tc.name,
				AgentID:  "verifier",
				ToolName: typeformTool,
				Input:    tc.input,
			})
			if err == nil {
				t.Fatalf("expected invalid input rejection, got %+v", res)
			}
			if value, calls := mock.snapshot(); value != typeformOldTitle || len(calls) != 0 {
				t.Fatalf("invalid input reached target: value=%v calls=%v", value, calls)
			}
		})
	}
}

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
	brevoOrigin  = "https://api.brevo.com"
	brevoSecret  = "mock-brevo-key" //nolint:gosec // Test fixture.
	brevoTool    = "brevo.contacts.update_first_name"
	brevoPath    = "/v3/contacts/42?identifierType=contact_id"
	brevoOldName = `Zoë "Zo"`
	brevoNewName = `Ada \ <Lovelace>`
)

func brevoInput() map[string]any {
	return map[string]any{"contact_id": "42", "first_name": brevoNewName}
}

// brevoMock holds the one value the connector changes, and the calls it got.
type brevoMock struct {
	mu    sync.Mutex
	value any
	calls []string
}

func (s *brevoMock) snapshot() (any, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.value, slices.Clone(s.calls)
}

func (s *brevoMock) set(value any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = value
}

func newStrictBrevoMock(t *testing.T, initial any) (*httptest.Server, *brevoMock) {
	t.Helper()
	state := &brevoMock{value: initial}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		state.calls = append(state.calls, r.Method)

		if r.Header.Get("api-key") != brevoSecret || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.RequestURI() != brevoPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			// Brevo leaves out attributes that were never set.
			attributes := map[string]any{"LASTNAME": "Kept"}
			if state.value != nil {
				attributes["FIRSTNAME"] = state.value
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "email": "contact@example.com", "attributes": attributes})
		case http.MethodPut:
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload struct {
				Attributes struct {
					FirstName *string `json:"FIRSTNAME"`
				} `json:"attributes"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if dec.Decode(&payload) != nil || dec.Decode(new(any)) != io.EOF || payload.Attributes.FirstName == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.value = *payload.Attributes.FirstName
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

func brevoManifest(t *testing.T, targetURL string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "compensators", "brevo", "contact_update_first_name.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), brevoOrigin) {
		t.Fatalf("manifest does not use %s", brevoOrigin)
	}
	path := filepath.Join(t.TempDir(), "contact_update_first_name.yaml")
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(string(raw), brevoOrigin, targetURL)), 0o600); err != nil { //nolint:gosec // Written to t.TempDir().
		t.Fatal(err)
	}
	return path
}

func newBrevoRuntime(t *testing.T, targetURL string) (*ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m, errs := ocs.ValidateFile(brevoManifest(t, targetURL))
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "brevo.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: brevoSecret}})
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
		Rules:         []policy.Rule{{ID: "brevo", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	return store, gateway.NewExecutor(store, coord, pe, r, gate.NewService(gate.Config{}, store, coord), manifests)
}

func TestStrictWireShapeMockForBrevo(t *testing.T) {

	for _, tc := range []struct {
		name, method, path, secret, contentType, body string
		want                                          int
	}{
		{"missing_key", "GET", brevoPath, "", "", "", 401},
		{"wrong_key", "GET", brevoPath, "wrong", "", "", 401},
		{"unknown_contact", "GET", "/v3/contacts/1?identifierType=contact_id", brevoSecret, "", "", 404},
		{"missing_identifier_type", "GET", "/v3/contacts/42", brevoSecret, "", "", 404},
		{"wrong_method", "PATCH", brevoPath, brevoSecret, "application/json", "{}", 405},
		{"missing_content_type", "PUT", brevoPath, brevoSecret, "", `{"attributes":{"FIRSTNAME":"Ada"}}`, 400},
		{"attribute_at_top_level", "PUT", brevoPath, brevoSecret, "application/json", `{"FIRSTNAME":"Ada"}`, 400},
		{"other_attribute", "PUT", brevoPath, brevoSecret, "application/json", `{"attributes":{"FIRSTNAME":"Ada","LASTNAME":"x"}}`, 400},
		{"get_contact", "GET", brevoPath, brevoSecret, "", "", 200},
		{"update_contact", "PUT", brevoPath, brevoSecret, "application/json", `{"attributes":{"FIRSTNAME":"Ada"}}`, 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newStrictBrevoMock(t, brevoOldName)
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.secret != "" {
				req.Header.Set("api-key", tc.secret)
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

func TestBrevoRollbackAndDrift(t *testing.T) {
	for _, tc := range []struct {
		name       string
		external   func(*brevoMock)
		wantStatus saga.RunStatus
		wantDLQ    int32
		wantValue  any
		wantCalls  []string
	}{
		{"restores_prior_name", func(*brevoMock) {}, saga.RunCompensated, 0, brevoOldName, []string{"GET", "PUT", "GET", "PUT"}},
		{"keeps_external_change", func(m *brevoMock) { m.set("Eve") }, saga.RunPartiallyCompensated, 1, "Eve", []string{"GET", "PUT", "GET"}},
		{"keeps_external_removal", func(m *brevoMock) { m.set(nil) }, saga.RunPartiallyCompensated, 1, nil, []string{"GET", "PUT", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock := newStrictBrevoMock(t, brevoOldName)
			store, exec := newBrevoRuntime(t, srv.URL)
			ctx := context.Background()
			runID := "brevo-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: runID, AgentID: "verifier", ToolName: brevoTool, Input: brevoInput(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			if value, calls := mock.snapshot(); value != any(brevoNewName) || !slices.Equal(calls, []string{"GET", "PUT"}) {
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
				if strings.Contains(string(ev.PayloadJSON), brevoSecret) {
					t.Fatal("credential leaked into audit records")
				}
			}
		})
	}
}

// A write must never be sent when the prior state cannot be restored later.
func TestBrevoRefusesUnrestorableState(t *testing.T) {
	for name, initial := range map[string]any{
		"never_set": nil,
		"empty":     "",
		"number":    float64(7),
		"boolean":   false,
	} {
		t.Run(name, func(t *testing.T) {
			srv, mock := newStrictBrevoMock(t, initial)
			_, exec := newBrevoRuntime(t, srv.URL)
			if res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID: "brevo-unrestorable", AgentID: "verifier", ToolName: brevoTool, Input: brevoInput(),
			}); err == nil {
				t.Fatalf("expected a refusal, got %+v", res)
			}
			if value, calls := mock.snapshot(); value != initial || slices.Contains(calls, "PUT") {
				t.Fatalf("unsafe write: value=%v calls=%v", value, calls)
			}
		})
	}
}

func TestBrevoFaultMatrix(t *testing.T) {
	t.Setenv("SAGAD_SECRET_BREVO_API_KEY", brevoSecret)
	srv, _ := newStrictBrevoMock(t, brevoOldName)
	rep, err := Run(context.Background(), Options{
		Mode:         ModeManifest,
		ManifestPath: brevoManifest(t, srv.URL),
		TargetURL:    srv.URL,
		Input:        brevoInput(),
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

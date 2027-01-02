package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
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
	calendlyTestToken  = "mock-calendly-personal-access-token" //nolint:gosec // G101: mock test fixture value.
	calendlyOrigin     = "https://api.calendly.com"
	calendlyEventUUID  = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	calendlyEventPath  = "/scheduled_events/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	calendlyCancelPath = "/scheduled_events/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/cancellation"
)

type calendlyMockState struct {
	mu        sync.Mutex
	status    string
	updatedAt string
	canceled  bool
	methods   []string
}

//nolint:unparam // helper returns full snapshot tuple for test symmetry
func (s *calendlyMockState) snapshot() (bool, string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.canceled, s.updatedAt, append([]string(nil), s.methods...)
}

func newStrictCalendlyMock(t *testing.T) (*httptest.Server, *calendlyMockState) {
	t.Helper()
	state := &calendlyMockState{
		status:    "active",
		updatedAt: "2027-01-02T10:00:00Z",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+calendlyTestToken {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"title": "Unauthenticated", "message": "Cannot authenticate caller"})
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch r.URL.Path {
		case calendlyEventPath:
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.mu.Lock()
			status := state.status
			updatedAt := state.updatedAt
			state.methods = append(state.methods, r.Method+" "+r.URL.Path)
			state.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": map[string]any{
				"uri":        calendlyOrigin + calendlyEventPath,
				"name":       "Mock interview",
				"status":     status,
				"updated_at": updatedAt,
			}})
		case calendlyCancelPath:
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var payload struct {
				Reason *string `json:"reason"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&payload); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if payload.Reason != nil && len(*payload.Reason) > 10000 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			state.mu.Lock()
			if state.canceled {
				state.methods = append(state.methods, r.Method+" "+r.URL.Path)
				state.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			state.canceled = true
			state.status = "canceled"
			state.updatedAt = "2027-01-02T10:01:00Z"
			state.methods = append(state.methods, r.Method+" "+r.URL.Path)
			state.mu.Unlock()

			reason := ""
			if payload.Reason != nil {
				reason = *payload.Reason
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"resource": map[string]any{
				"canceled_by":   "https://api.calendly.com/users/mock-host",
				"reason":        reason,
				"canceler_type": "host",
				"created_at":    "2027-01-02T10:01:00Z",
			}})
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"title": "Not Found", "message": "Requested resource not found"})
		}
	}))
	t.Cleanup(server.Close)
	return server, state
}

func TestStrictWireShapeMockForCalendlyScheduledEventCancel(t *testing.T) {
	srv, state := newStrictCalendlyMock(t)
	cases := []struct {
		name, method, path, auth, body, contentType, accept string
		status                                              int
	}{
		{"missing auth GET", http.MethodGet, calendlyEventPath, "", "", "", "", http.StatusUnauthorized},
		{"wrong auth GET", http.MethodGet, calendlyEventPath, "Bearer wrong", "", "", "", http.StatusUnauthorized},
		{"missing auth POST", http.MethodPost, calendlyCancelPath, "", `{}`, "application/json", "application/json", http.StatusUnauthorized},
		{"wrong auth POST", http.MethodPost, calendlyCancelPath, "Bearer wrong", `{"reason":"host request"}`, "application/json", "application/json", http.StatusUnauthorized},
		{"wrong read method", http.MethodPost, calendlyEventPath, "Bearer " + calendlyTestToken, "", "", "", http.StatusBadRequest},
		{"wrong cancel method", http.MethodGet, calendlyCancelPath, "Bearer " + calendlyTestToken, "", "", "application/json", http.StatusMethodNotAllowed},
		{"unknown event", http.MethodGet, "/scheduled_events/11111111-1111-4111-8111-111111111111", "Bearer " + calendlyTestToken, "", "", "", http.StatusNotFound},
		{"unknown query", http.MethodPost, calendlyCancelPath + "?unknown=1", "Bearer " + calendlyTestToken, `{}`, "application/json", "application/json", http.StatusBadRequest},
		{"wrong media type", http.MethodPost, calendlyCancelPath, "Bearer " + calendlyTestToken, `{}`, "text/plain", "application/json", http.StatusBadRequest},
		{"wrong accept", http.MethodPost, calendlyCancelPath, "Bearer " + calendlyTestToken, `{}`, "application/json", "text/plain", http.StatusBadRequest},
		{"unknown JSON field", http.MethodPost, calendlyCancelPath, "Bearer " + calendlyTestToken, `{"reason":"host request","extra":true}`, "application/json", "application/json", http.StatusBadRequest},
		{"reason wrong type", http.MethodPost, calendlyCancelPath, "Bearer " + calendlyTestToken, `{"reason":123}`, "application/json", "application/json", http.StatusBadRequest},
		{"malformed JSON", http.MethodPost, calendlyCancelPath, "Bearer " + calendlyTestToken, `{"reason":`, "application/json", "application/json", http.StatusBadRequest},
		{"trailing JSON", http.MethodPost, calendlyCancelPath, "Bearer " + calendlyTestToken, `{}` + `{}`, "application/json", "application/json", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.status {
				t.Fatalf("got %d, want %d", resp.StatusCode, tc.status)
			}
		})
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"without reason", `{}`},
		{"with reason", `{"reason":"host request"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state.mu.Lock()
			state.status = "active"
			state.updatedAt = "2027-01-02T10:00:00Z"
			state.canceled = false
			state.methods = nil
			state.mu.Unlock()

			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+calendlyCancelPath, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+calendlyTestToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("got %d, want %d", resp.StatusCode, http.StatusCreated)
			}
			var envelope struct {
				Resource struct {
					Reason       string `json:"reason"`
					CancelerType string `json:"canceler_type"`
					CreatedAt    string `json:"created_at"`
				} `json:"resource"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Resource.CancelerType != "host" || envelope.Resource.CreatedAt == "" {
				t.Fatalf("unexpected successful cancellation response: %+v", envelope)
			}
		})
	}

	state.mu.Lock()
	state.status = "active"
	state.updatedAt = "2027-01-02T10:00:00Z"
	state.canceled = false
	state.methods = nil
	state.mu.Unlock()
	if canceled, _, methods := state.snapshot(); canceled || len(methods) != 0 {
		t.Fatalf("invalid requests changed scheduled event state: canceled=%v methods=%v", canceled, methods)
	}
}

func calendlyTestManifest(t *testing.T, target string, input map[string]any) *ocs.Manifest {
	t.Helper()
	m, errs := ocs.ValidateFile(filepath.Join("..", "..", "..", "compensators", "calendly", "scheduled_event_cancel.yaml"))
	if len(errs) != 0 {
		t.Fatalf("invalid Calendly manifest: %v", errs)
	}
	if m.Metadata.Name != "calendly.scheduled_events.cancel" ||
		m.Spec.Reversibility != ocs.ReversibilityIrreversible ||
		m.Spec.Compensate != nil ||
		m.Spec.GatePolicy == nil ||
		!m.Spec.GatePolicy.RequireApproval ||
		m.Spec.RetryPolicy == nil ||
		m.Spec.RetryPolicy.MaxAttempts != 1 {
		t.Fatalf("expected gated, non-retrying irreversible connector: %+v", m.Spec)
	}
	for _, tc := range []struct {
		op   *ocs.Operation
		path string
	}{
		{m.Spec.Preflight, calendlyEventPath},
		{m.Spec.Forward, calendlyCancelPath},
	} {
		if tc.op == nil || tc.op.TimeoutMs <= 0 {
			t.Fatal("operation requires explicit timeout")
		}
		u, err := runner.RenderTemplate(tc.op.URL, runner.TemplateContext{Input: input})
		if err != nil || u != calendlyOrigin+tc.path {
			t.Fatalf("unexpected rendered URL %q: %v", u, err)
		}
		tc.op.URL = target + strings.TrimPrefix(u, calendlyOrigin)
	}
	return m
}

func TestCalendlyScheduledEventCancelGateAndRollback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		drift bool
	}{
		{"approved_cancel", false},
		{"drift_blocks_cancel", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv, state := newStrictCalendlyMock(t)
			input := map[string]any{"uuid": calendlyEventUUID, "reason": "host request"}
			m := calendlyTestManifest(t, srv.URL, input)
			store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "calendly.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatal(err)
			}
			r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{
				m.Spec.CredentialRef: calendlyTestToken,
			}})
			r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
			rec, err := audit.NewChainRecorder([]byte(strings.Repeat("c", 32)))
			if err != nil {
				t.Fatal(err)
			}
			coord := saga.NewCoordinator(store, rec)
			manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
			pe, err := policy.NewEngine(&policy.Config{
				APIVersion:    "policy.sagad.io/v1alpha1",
				Version:       "verify",
				DefaultAction: "deny",
				Rules:         []policy.Rule{{ID: "calendly-cancel", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
			}, manifests)
			if err != nil {
				t.Fatal(err)
			}
			gateSvc := gate.NewService(gate.Config{}, store, coord)
			exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

			for _, bad := range []map[string]any{
				{"uuid": "11111111-1111-4111-8111-111111111111\n", "reason": "host request"},
				{"uuid": calendlyEventUUID, "reason": 123},
				{"uuid": calendlyEventUUID, "reason": strings.Repeat("x", 10001)},
				{"uuid": calendlyEventUUID, "reason": "host request", "extra": true},
			} {
				_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
					RunID: "invalid-calendly", AgentID: "verifier", ToolName: m.Metadata.Name, Input: bad,
				})
				if !errors.Is(err, gateway.ErrPolicyDenied) {
					t.Fatalf("expected invalid input denial for %v, got %v", bad, err)
				}
			}

			_, err = exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: "calendly-run", AgentID: "verifier", ToolName: m.Metadata.Name, Input: input,
			})
			var ge *gateway.GateError
			if !errors.As(err, &ge) {
				t.Fatalf("expected human approval gate, got %v", err)
			}
			if canceled, _, methods := state.snapshot(); canceled || !reflect.DeepEqual(methods, []string{"GET " + calendlyEventPath}) {
				t.Fatalf("gate must only preflight: canceled=%v methods=%v", canceled, methods)
			}

			if tc.drift {
				state.mu.Lock()
				state.updatedAt = "2027-01-02T10:00:30Z"
				state.mu.Unlock()
			}
			err = gateSvc.ApproveStep(ctx, ge.RunID, ge.StepSeq, "operator", "mock approval")
			canceled, _, methods := state.snapshot()
			if tc.drift {
				if !errors.Is(err, runner.ErrDriftDetected) || canceled {
					t.Fatalf("expected drift to prevent cancellation: %v / canceled=%v", err, canceled)
				}
				if !reflect.DeepEqual(methods, []string{"GET " + calendlyEventPath, "GET " + calendlyEventPath}) {
					t.Fatalf("unexpected requests after drift: %v", methods)
				}
			} else {
				if err != nil || !canceled {
					t.Fatalf("approved cancellation failed: %v / canceled=%v", err, canceled)
				}
				want := []string{"GET " + calendlyEventPath, "GET " + calendlyEventPath, "POST " + calendlyCancelPath}
				if !reflect.DeepEqual(methods, want) {
					t.Fatalf("requests: %v, want %v", methods, want)
				}

				rollback, rbErr := exec.RollbackRun(ctx, ge.RunID, "operator", "mock rollback")
				if rbErr != nil {
					t.Fatal(rbErr)
				}
				if rollback.Status == string(saga.RunCompensated) || len(rollback.Warnings) == 0 {
					t.Fatalf("irreversible cancellation must not be reported as compensated: %+v", rollback)
				}
				canceledAfter, _, callsAfter := state.snapshot()
				if canceledAfter != canceled || !reflect.DeepEqual(callsAfter, methods) {
					t.Fatalf("rollback attempted an undo or changed state: canceled=%v methods=%v", canceledAfter, callsAfter)
				}

				postCount := 0
				for _, call := range callsAfter {
					if call == "POST "+calendlyCancelPath {
						postCount++
					}
				}
				if postCount != 1 {
					t.Fatalf("retry policy allowed repeated cancellation attempts: %d", postCount)
				}
			}

			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				events, err := tx.ListAuditEvents(ctx, ge.RunID)
				if err != nil {
					return err
				}
				if len(events) == 0 {
					return errors.New("expected audit events")
				}
				for _, event := range events {
					if bytes.Contains(event.PayloadJSON, []byte(calendlyTestToken)) {
						return errors.New("Calendly personal access token leaked into audit payload")
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

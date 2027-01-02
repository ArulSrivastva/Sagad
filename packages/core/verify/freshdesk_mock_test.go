package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	freshdeskOrigin = "https://{{ .input.domain }}.freshdesk.com"
	freshdeskKey    = "mock-freshdesk-key"           //nolint:gosec // Test fixture.
	freshdeskSecret = "bW9jay1mcmVzaGRlc2sta2V5Olg=" //nolint:gosec // Test fixture: "mock-freshdesk-key:X".
	freshdeskTool   = "freshdesk.tickets.update"
	freshdeskPath   = "/api/v2/tickets/1000042"
	freshdeskUpdate = `{"status":4,"priority":3}`

	freshdeskGET     = "GET " + freshdeskPath
	freshdeskForward = "PUT " + freshdeskPath + " " + freshdeskUpdate
	freshdeskRestore = "PUT " + freshdeskPath + ` {"status":2,"priority":1}`
)

func freshdeskInput() map[string]any {
	// A ticket ID of seven digits must not turn into exponent notation in the URL.
	return map[string]any{"domain": "acme", "ticket_id": "1000042", "status": 4, "priority": 3}
}

// freshdeskMock serves one ticket and records every request it gets.
type freshdeskMock struct {
	mu     sync.Mutex
	ticket map[string]any
	writes int
	calls  []string
	// putFailures are the statuses of the next PUTs, which change nothing.
	putFailures []int
}

func (s *freshdeskMock) snapshot() (any, any, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ticket["status"], s.ticket["priority"], slices.Clone(s.calls)
}

// change sets fields of the ticket. With touch it also moves updated_at.
func (s *freshdeskMock) change(touch bool, fields map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range fields {
		s.ticket[k] = v
	}
	if touch {
		s.touch()
	}
}

func (s *freshdeskMock) failPUTs(statuses ...int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putFailures = statuses
}

func (s *freshdeskMock) touch() {
	s.writes++
	s.ticket["updated_at"] = fmt.Sprintf("2027-01-01T12:00:%02dZ", s.writes)
}

func newStrictFreshdeskMock(t *testing.T, status int) (*httptest.Server, *freshdeskMock) {
	t.Helper()
	state := &freshdeskMock{ticket: map[string]any{
		"id": 1000042, "status": status, "priority": 1, "updated_at": "2027-01-01T12:00:00Z",
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		raw, err := io.ReadAll(r.Body)
		state.calls = append(state.calls, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(raw)))

		if user, password, ok := r.BasicAuth(); !ok || user != freshdeskKey || password != "X" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != freshdeskPath || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil || r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if len(raw) != 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case http.MethodPut:
			// The body must be exactly the two integer fields, in this order.
			var body struct {
				Status   int `json:"status"`
				Priority int `json:"priority"`
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			decErr := dec.Decode(&body)
			exact := fmt.Sprintf(`{"status":%d,"priority":%d}`, body.Status, body.Priority)
			if r.Header.Get("Content-Type") != "application/json" || decErr != nil || string(raw) != exact ||
				body.Status < 2 || body.Priority < 1 || body.Priority > 4 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(state.putFailures) > 0 {
				w.WriteHeader(state.putFailures[0])
				state.putFailures = state.putFailures[1:]
				return
			}
			state.ticket["status"], state.ticket["priority"] = body.Status, body.Priority
			state.touch()
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		reply := map[string]any{"echoed_authorization": r.Header.Get("Authorization")}
		for k, v := range state.ticket {
			reply[k] = v
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

func loadFreshdeskManifest(t *testing.T, targetURL string) *ocs.Manifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "compensators", "freshdesk", "ticket_update.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), freshdeskOrigin+"/api/v2/tickets/"); got != 4 {
		t.Fatalf("expected 4 operations on %s, got %d", freshdeskOrigin, got)
	}
	m, errs := ocs.ValidateBytes("ticket_update.yaml", []byte(strings.ReplaceAll(string(raw), freshdeskOrigin, targetURL)))
	if len(errs) > 0 {
		t.Fatalf("manifest validation failed: %v", errs)
	}
	return m
}

func newFreshdeskRunner(m *ocs.Manifest) *runner.Runner {
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: freshdeskSecret}})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	return r
}

func newFreshdeskRuntime(t *testing.T, targetURL string) (*ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	m := loadFreshdeskManifest(t, targetURL)
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "freshdesk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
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
		Rules:         []policy.Rule{{ID: "freshdesk", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	return store, gateway.NewExecutor(store, coord, pe, newFreshdeskRunner(m), gateSvc, manifests)
}

// assertNoFreshdeskSecret checks everything the run left in the ledger.
func assertNoFreshdeskSecret(t *testing.T, store *ledger.SQLiteStore, runID string) {
	t.Helper()
	var dump []byte
	if err := store.WithTx(context.Background(), func(tx ledger.Tx) error {
		events, err := tx.ListAuditEvents(context.Background(), runID)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return errors.New("expected audit events")
		}
		for _, ev := range events {
			dump = append(dump, ev.PayloadJSON...)
		}
		steps, err := tx.ListSteps(context.Background(), runID)
		if err != nil {
			return err
		}
		for _, s := range steps {
			dump = append(append(dump, s.InputJSON...), s.OutputJSON...)
			if snap, snapErr := tx.GetPreSnapshot(context.Background(), runID, s.StepSeq); snapErr == nil {
				dump = append(dump, snap.PayloadJSON...)
			}
		}
		entries, err := tx.ListDLQEntries(context.Background(), false)
		for _, e := range entries {
			dump = append(append(dump, e.ErrorDetail...), e.ExpectedStateJSON...)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{freshdeskSecret, freshdeskKey} {
		if strings.Contains(string(dump), secret) {
			t.Fatal("credential leaked into the ledger")
		}
	}
}

func TestStrictWireShapeMockForFreshdesk(t *testing.T) {
	auth := "Basic " + freshdeskSecret
	for _, tc := range []struct {
		name, method, path, auth, contentType, body string
		want                                        int
	}{
		{"missing_auth", "GET", freshdeskPath, "", "", "", 401},
		{"bearer_auth", "GET", freshdeskPath, "Bearer " + freshdeskSecret, "", "", 401},
		{"other_ticket", "GET", "/api/v2/tickets/1", auth, "", "", 404},
		{"query_string", "GET", freshdeskPath + "?include=stats", auth, "", "", 404},
		{"wrong_method", "PATCH", freshdeskPath, auth, "application/json", freshdeskUpdate, 405},
		{"form_body", "PUT", freshdeskPath, auth, "application/x-www-form-urlencoded", "status=4", 400},
		{"wrapped_body", "PUT", freshdeskPath, auth, "application/json", `{"ticket":{"status":4,"priority":3}}`, 400},
		{"extra_field", "PUT", freshdeskPath, auth, "application/json", `{"status":4,"priority":3,"tags":[]}`, 400},
		{"string_status", "PUT", freshdeskPath, auth, "application/json", `{"status":"4","priority":3}`, 400},
		{"missing_priority", "PUT", freshdeskPath, auth, "application/json", `{"status":4}`, 400},
		{"get_ticket", "GET", freshdeskPath, auth, "", "", 200},
		{"update_ticket", "PUT", freshdeskPath, auth, "application/json", freshdeskUpdate, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newStrictFreshdeskMock(t, 2)
			req, err := http.NewRequestWithContext(context.Background(), tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept", "application/json")
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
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

func TestFreshdeskRollbackAndDrift(t *testing.T) {
	forward := []string{freshdeskGET, freshdeskGET, freshdeskForward}
	refused := []string{freshdeskGET}
	for _, tc := range []struct {
		name                     string
		priorStatus              int
		external                 func(*freshdeskMock)
		wantStatus, wantPriority any
		wantRollback             saga.RunStatus
		wantCalls                []string
	}{
		{"restores", 2, func(*freshdeskMock) {}, 2, 1, saga.RunCompensated, []string{freshdeskGET, freshdeskRestore}},
		{"restores_custom_status", 8, func(*freshdeskMock) {}, 8, 1, saga.RunCompensated,
			[]string{freshdeskGET, "PUT " + freshdeskPath + ` {"status":8,"priority":1}`}},
		{"keeps_external_status", 2, func(m *freshdeskMock) { m.change(true, map[string]any{"status": 5}) },
			5, 3, saga.RunPartiallyCompensated, refused},
		{"keeps_status_from_same_second", 2, func(m *freshdeskMock) { m.change(false, map[string]any{"status": 5}) },
			5, 3, saga.RunPartiallyCompensated, refused},
		{"keeps_external_priority", 2, func(m *freshdeskMock) { m.change(true, map[string]any{"priority": 4}) },
			4, 4, saga.RunPartiallyCompensated, refused},
		{"blocks_on_updated_at_alone", 2, func(m *freshdeskMock) { m.change(true, nil) },
			4, 3, saga.RunPartiallyCompensated, refused},
		{"blocks_on_missing_updated_at", 2, func(m *freshdeskMock) { m.change(false, map[string]any{"updated_at": nil}) },
			4, 3, saga.RunPartiallyCompensated, refused},
		{"failed_undo_goes_to_dlq", 2, func(m *freshdeskMock) { m.failPUTs(http.StatusBadRequest) },
			4, 3, saga.RunPartiallyCompensated, []string{freshdeskGET, freshdeskRestore}},
		{"denied_undo_goes_to_dlq", 2, func(m *freshdeskMock) { m.failPUTs(http.StatusForbidden) },
			4, 3, saga.RunPartiallyCompensated, []string{freshdeskGET, freshdeskRestore}},
		{"retries_undo", 2, func(m *freshdeskMock) { m.failPUTs(http.StatusServiceUnavailable) }, 2, 1, saga.RunCompensated,
			[]string{freshdeskGET, freshdeskRestore, freshdeskGET, freshdeskRestore}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, mock := newStrictFreshdeskMock(t, tc.priorStatus)
			store, exec := newFreshdeskRuntime(t, srv.URL)
			ctx := context.Background()
			runID := "freshdesk-" + tc.name

			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: runID, AgentID: "verifier", ToolName: freshdeskTool, Input: freshdeskInput(),
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.State != saga.StateCommitted {
				t.Fatalf("expected COMMITTED, got %s", res.State)
			}
			if _, _, calls := mock.snapshot(); !slices.Equal(calls, forward) {
				t.Fatalf("unexpected forward calls: %q", calls)
			}
			tc.external(mock)

			// The second rollback must not send anything.
			var calls []string
			for range 2 {
				rb, err := exec.RollbackRun(ctx, runID, "verifier", "test rollback")
				if err != nil {
					t.Fatal(err)
				}
				if rb.Status != string(tc.wantRollback) || (rb.DlqCount == 0) != (tc.wantRollback == saga.RunCompensated) {
					t.Fatalf("unexpected rollback result: %+v", rb)
				}
				var status, priority any
				status, priority, calls = mock.snapshot()
				if status != tc.wantStatus || priority != tc.wantPriority {
					t.Fatalf("unexpected ticket: status=%v priority=%v", status, priority)
				}
			}
			if !slices.Equal(calls[len(forward):], tc.wantCalls) {
				t.Fatalf("unexpected rollback calls: %q", calls[len(forward):])
			}
			assertNoFreshdeskSecret(t, store, runID)
		})
	}
}

// A retried client call or a transient failure must not lose the first snapshot.
func TestFreshdeskForwardRetries(t *testing.T) {
	srv, mock := newStrictFreshdeskMock(t, 2)
	mock.failPUTs(http.StatusTooManyRequests)
	_, exec := newFreshdeskRuntime(t, srv.URL)
	ctx := context.Background()
	req := gateway.CallRequest{
		RunID: "freshdesk-retry", AgentID: "verifier", ToolName: freshdeskTool,
		ClientCallKey: "call-1", Input: freshdeskInput(),
	}
	for range 2 {
		res, err := exec.ExecuteToolCall(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		if res.State != saga.StateCommitted {
			t.Fatalf("expected COMMITTED, got %s", res.State)
		}
	}
	rb, err := exec.RollbackRun(ctx, req.RunID, "verifier", "test rollback")
	if err != nil {
		t.Fatal(err)
	}
	status, priority, calls := mock.snapshot()
	want := []string{freshdeskGET, freshdeskGET, freshdeskForward, freshdeskForward, freshdeskGET, freshdeskRestore}
	if rb.Status != string(saga.RunCompensated) || status != 2 || priority != 1 || !slices.Equal(calls, want) {
		t.Fatalf("unexpected result: %+v status=%v priority=%v calls=%q", rb, status, priority, calls)
	}
}

// A write must never be sent when the prior state cannot be restored later.
func TestFreshdeskRefusesUnrestorableState(t *testing.T) {
	for name, fields := range map[string]map[string]any{
		"null_status":      {"status": nil},
		"text_status":      {"status": "open"},
		"null_priority":    {"priority": nil},
		"unknown_priority": {"priority": 9},
		"null_updated_at":  {"updated_at": nil},
		"empty_updated_at": {"updated_at": ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv, mock := newStrictFreshdeskMock(t, 2)
			mock.change(false, fields)
			_, exec := newFreshdeskRuntime(t, srv.URL)
			if res, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
				RunID: "freshdesk-unrestorable", AgentID: "verifier", ToolName: freshdeskTool, Input: freshdeskInput(),
			}); err == nil {
				t.Fatalf("expected a refusal, got %+v", res)
			}
			if _, _, calls := mock.snapshot(); !slices.Equal(calls, []string{freshdeskGET, freshdeskGET}) {
				t.Fatalf("unsafe write: calls=%q", calls)
			}
		})
	}
}

// An approved step skips undo_preflight, so the forward template checks the snapshot too.
func TestFreshdeskForwardNeedsSnapshot(t *testing.T) {
	full := map[string]any{"status": 2, "priority": 1, "updated_at": "2027-01-01T12:00:00Z"}
	for key := range full {
		for _, null := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_null=%t", key, null), func(t *testing.T) {
				pre := map[string]any{}
				for k, v := range full {
					pre[k] = v
				}
				if null {
					pre[key] = nil
				} else {
					delete(pre, key)
				}
				srv, mock := newStrictFreshdeskMock(t, 2)
				m := loadFreshdeskManifest(t, srv.URL)
				_, err := newFreshdeskRunner(m).RunForward(context.Background(), m, runner.TemplateContext{
					Input: freshdeskInput(), Preflight: pre,
				})
				if !errors.Is(err, runner.ErrPreDispatch) {
					t.Fatalf("expected ErrPreDispatch, got %v", err)
				}
				if _, _, calls := mock.snapshot(); len(calls) != 0 {
					t.Fatalf("unsafe write: calls=%q", calls)
				}
			})
		}
	}
}

func TestFreshdeskSchemaRejections(t *testing.T) {
	srv, mock := newStrictFreshdeskMock(t, 2)
	_, exec := newFreshdeskRuntime(t, srv.URL)
	for i, tc := range []struct {
		field string
		value any // nil removes the field
	}{
		{"domain", "evil.example.com/"},
		{"domain", "evil.com#"},
		{"domain", "user@evil"},
		{"domain", "evil:80"},
		{"domain", "acme\n"},
		{"domain", "-acme"},
		{"domain", ""},
		{"ticket_id", "1/../2"},
		{"ticket_id", "42?include=stats"},
		{"ticket_id", "0"},
		{"ticket_id", 42},
		{"status", 1},
		{"status", "4"},
		{"status", 2.5},
		{"priority", 0},
		{"priority", 5},
		{"status", nil},
		{"priority", nil},
		{"subject", "unexpected"},
	} {
		input := freshdeskInput()
		if tc.value == nil {
			delete(input, tc.field)
		} else {
			input[tc.field] = tc.value
		}
		_, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
			RunID: fmt.Sprintf("freshdesk-schema-%d", i), AgentID: "verifier", ToolName: freshdeskTool, Input: input,
		})
		if !errors.Is(err, gateway.ErrPolicyDenied) {
			t.Errorf("%s=%#v: expected POLICY_DENIED, got %v", tc.field, tc.value, err)
		}
	}
	if _, _, calls := mock.snapshot(); len(calls) != 0 {
		t.Fatalf("rejected input reached the target: %q", calls)
	}
}

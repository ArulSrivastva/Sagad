package verify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
	renderServiceID = "srv-example123"
	renderPath      = "/v1/services/" + renderServiceID
	renderOrigin    = "https://api.render.com"
)

type renderServiceState struct {
	suspended  string
	suspenders []string
}

type renderMock struct {
	mu       sync.Mutex
	service  renderServiceState
	requests []string
}

func (m *renderMock) snapshot() (string, []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.service.suspended, slices.Clone(m.requests)
}

func newStrictRenderMock(t *testing.T, key string, initial renderServiceState, failures map[string]int) (*httptest.Server, *renderMock) {
	t.Helper()
	mock := &renderMock{service: initial}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error("could not read Render request body")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !slices.Equal(r.Header.Values("Authorization"), []string{"Bearer " + key}) {
			t.Error("expected one Render bearer credential")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !slices.Equal(r.Header.Values("Accept"), []string{"application/json"}) {
			t.Error("expected one JSON Accept header")
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		if len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
			len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 ||
			len(r.Header.Values("If-Match")) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
			t.Error("unexpected body, header, or query in Render request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		mock.mu.Lock()
		defer mock.mu.Unlock()
		request := r.Method + " " + r.URL.EscapedPath()
		mock.requests = append(mock.requests, request)
		if status := failures[request]; status != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			// A hostile upstream may echo the request credential in its error body.
			_ = json.NewEncoder(w).Encode(map[string]string{"message": r.Header.Get("Authorization")})
			return
		}
		switch request {
		case "GET " + renderPath:
			w.Header().Set("Content-Type", "application/json")
			service := map[string]any{"id": renderServiceID, "suspenders": mock.service.suspenders}
			if mock.service.suspended != "" {
				service["suspended"] = mock.service.suspended
			}
			_ = json.NewEncoder(w).Encode(service)
		case "POST " + renderPath + "/suspend":
			mock.service = renderServiceState{"suspended", []string{"user"}}
			w.WriteHeader(http.StatusAccepted)
		case "POST " + renderPath + "/resume":
			mock.service = renderServiceState{"not_suspended", []string{}}
			w.WriteHeader(http.StatusAccepted)
		default:
			t.Errorf("unexpected Render method or path %s", request)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, mock
}

func newRenderTestRuntime(t *testing.T, targetURL, key string) (*ocs.Manifest, *ledger.SQLiteStore, *gateway.Executor) {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join("..", "..", "..", "compensators", "render", "service_suspend.yaml")
	m, errs := ocs.ValidateFile(path)
	if len(errs) > 0 {
		t.Fatalf("validate Render manifest: %v", errs)
	}
	if m.Spec.DriftCheck == nil || m.Spec.DriftCheck.Mode != "strict_cas" ||
		m.Spec.Audit == nil || !slices.Contains(m.Spec.Audit.RedactFields, "$.headers.Authorization") {
		t.Fatal("Render manifest requires strict CAS and Authorization redaction")
	}
	for _, url := range []*string{&m.Spec.Preflight.URL, &m.Spec.UndoPreflight.URL, &m.Spec.Forward.URL, &m.Spec.Compensate.URL} {
		path, ok := strings.CutPrefix(*url, renderOrigin)
		if !ok || !strings.HasPrefix(path, "/") {
			t.Fatal("Render operation must target the official API origin")
		}
		*url = targetURL + path
	}

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "render.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{m.Spec.CredentialRef: key}})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	recorder, err := audit.NewChainRecorder([]byte(strings.Repeat("r", 32)))
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, recorder)
	manifests := map[string]*ocs.Manifest{m.Metadata.Name: m}
	engine, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "verify",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "render-suspend", Tool: m.Metadata.Name, Action: policy.ActionAllow}},
	}, manifests)
	if err != nil {
		t.Fatal(err)
	}
	return m, store, gateway.NewExecutor(store, coord, engine, r, gate.NewService(gate.Config{}, store, coord), manifests)
}

func TestRenderServiceSuspendWireShape(t *testing.T) {
	const (
		get     = "GET " + renderPath
		suspend = "POST " + renderPath + "/suspend"
		resume  = "POST " + renderPath + "/resume"
	)
	active := renderServiceState{"not_suspended", []string{}}
	suspended := renderServiceState{"suspended", []string{"user"}}
	for _, tc := range []struct {
		name       string
		initial    renderServiceState
		drift      renderServiceState
		failures   map[string]int
		forwardErr error
		wantDLQ    string
		wantStatus string
		wantCalls  []string
	}{
		{
			name: "restores_service", initial: active,
			wantStatus: "not_suspended", wantCalls: []string{get, get, suspend, get, resume},
		},
		{
			name: "rejects_already_suspended", initial: suspended, forwardErr: gateway.ErrAwaitingGate,
			wantStatus: "suspended", wantCalls: []string{get, get},
		},
		{
			name: "rejects_missing_suspension_status", initial: renderServiceState{}, forwardErr: gateway.ErrAwaitingGate,
			wantCalls: []string{get, get},
		},
		{
			name: "preserves_external_resume", initial: active, drift: active, wantDLQ: "compensation_failed",
			wantStatus: "not_suspended", wantCalls: []string{get, get, suspend, get},
		},
		{
			name: "preserves_billing_suspension", initial: active, drift: renderServiceState{"suspended", []string{"billing"}}, wantDLQ: "drift_detected",
			wantStatus: "suspended", wantCalls: []string{get, get, suspend, get},
		},
		{
			name: "lookup_401", initial: active, failures: map[string]int{get: http.StatusUnauthorized},
			forwardErr: runner.ErrPermissionDenied, wantStatus: "not_suspended", wantCalls: []string{get},
		},
		{
			name: "lookup_404", initial: active, failures: map[string]int{get: http.StatusNotFound},
			forwardErr: runner.ErrNonRetryable, wantStatus: "not_suspended", wantCalls: []string{get},
		},
		{
			name: "suspend_403", initial: active, failures: map[string]int{suspend: http.StatusForbidden},
			forwardErr: runner.ErrPermissionDenied, wantStatus: "not_suspended", wantCalls: []string{get, get, suspend},
		},
		{
			name: "suspend_429", initial: active, failures: map[string]int{suspend: http.StatusTooManyRequests},
			forwardErr: runner.ErrIndeterminateOutcome, wantStatus: "not_suspended", wantCalls: []string{get, get, suspend},
		},
		{
			name: "resume_503", initial: active, failures: map[string]int{resume: http.StatusServiceUnavailable},
			wantDLQ: "compensation_failed", wantStatus: "suspended", wantCalls: []string{get, get, suspend, get, resume},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := "mock-render-" + tc.name
			srv, mock := newStrictRenderMock(t, key, tc.initial, tc.failures)
			m, store, exec := newRenderTestRuntime(t, srv.URL, key)
			ctx := context.Background()
			res, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
				RunID: tc.name, AgentID: "verifier", ToolName: m.Metadata.Name,
				Input: map[string]any{"service_id": renderServiceID},
			})
			if err != nil && strings.Contains(err.Error(), key) {
				t.Fatal("Render credential leaked into forward error")
			}
			if !errors.Is(err, tc.forwardErr) {
				t.Fatalf("forward error = %v, want %v", err, tc.forwardErr)
			}
			if tc.forwardErr == nil {
				if state, _ := mock.snapshot(); res.State != saga.StateCommitted || state != "suspended" {
					t.Fatalf("forward got step %s and service %q", res.State, state)
				}
				if tc.drift.suspended != "" {
					mock.mu.Lock()
					mock.service = tc.drift
					mock.mu.Unlock()
				}
				rb, err := exec.RollbackRun(ctx, tc.name, "verifier", "restore Render service")
				if err != nil {
					t.Fatal("Render rollback returned an unexpected error")
				}
				wantRun, wantCount := saga.RunCompensated, int32(0)
				if tc.wantDLQ != "" {
					wantRun = saga.RunPartiallyCompensated
					wantCount = 1
				}
				if rb.Status != string(wantRun) || rb.DlqCount != wantCount {
					t.Fatalf("rollback got %s and %d DLQ entries, want %s and %d", rb.Status, rb.DlqCount, wantRun, wantCount)
				}
			}
			if state, calls := mock.snapshot(); state != tc.wantStatus || !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("got status %q and calls %v, want %q and %v", state, calls, tc.wantStatus, tc.wantCalls)
			}
			var events []*ledger.AuditEvent
			var dlq []*ledger.DLQEntry
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				var err error
				if events, err = tx.ListAuditEvents(ctx, tc.name); err != nil {
					return err
				}
				dlq, err = tx.ListDLQEntries(ctx, true)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if len(events) == 0 {
				t.Fatal("expected Render audit events")
			}
			for _, event := range events {
				if strings.Contains(string(event.PayloadJSON), key) {
					t.Fatal("Render credential leaked into audit record")
				}
			}
			if tc.wantDLQ != "" {
				if len(dlq) != 1 || dlq[0].Reason != tc.wantDLQ {
					t.Fatalf("expected one DLQ entry with reason %s", tc.wantDLQ)
				}
				if strings.Contains(dlq[0].ErrorDetail, key) {
					t.Fatal("Render credential leaked into DLQ detail")
				}
			} else if len(dlq) != 0 {
				t.Fatal("unexpected Render DLQ entry")
			}
		})
	}
}

func TestRenderServiceSuspendRejectsInvalidID(t *testing.T) {
	srv, mock := newStrictRenderMock(t, "mock-render", renderServiceState{}, nil)
	m, _, exec := newRenderTestRuntime(t, srv.URL, "mock-render")
	_, err := exec.ExecuteToolCall(context.Background(), gateway.CallRequest{
		RunID: "invalid-path", AgentID: "verifier", ToolName: m.Metadata.Name,
		Input: map[string]any{"service_id": "srv-id/../other?x=1"},
	})
	if err == nil {
		t.Fatal("expected invalid Render service ID to be rejected")
	}
	if _, calls := mock.snapshot(); len(calls) != 0 {
		t.Fatalf("invalid Render service ID triggered HTTP requests: %v", calls)
	}
}

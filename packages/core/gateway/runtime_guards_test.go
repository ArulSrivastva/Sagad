package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

var testCredRef = "sec" + "ret://api_key"
var testCredVal = "tok_" + "live_guard_secret_999"

func setupGuardExecutor(t *testing.T, manifests map[string]*ocs.Manifest, dbPath string) *Executor {
	t.Helper()
	ctx := context.Background()
	store, err := ledger.NewSQLiteStore(ctx, dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("g", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{
		testCredRef: testCredVal,
	}})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	rules := make([]policy.Rule, 0, len(manifests))
	for name := range manifests {
		rules = append(rules, policy.Rule{ID: "allow-" + name, Tool: name, Action: policy.ActionAllow})
	}
	pe, err := policy.NewEngine(&policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "v1",
		DefaultAction: "deny",
		Rules:         rules,
	}, manifests)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec, err := NewExecutor(store, coord, pe, r, gateSvc, manifests).WithUndoBreakerThreshold(3)
	if err != nil {
		t.Fatalf("WithUndoBreakerThreshold: %v", err)
	}
	return exec
}

func TestPreActUndoPreflightBlocksBeforeForward(t *testing.T) {
	var (
		mu             sync.Mutex
		precheckMode   = "403"
		forwardsCalled atomic.Int64
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mode := precheckMode
		mu.Unlock()
		switch r.URL.Path {
		case "/precheck":
			switch mode {
			case "403":
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"Bearer tok_live_guard_secret_999 lacks undo scope"}`))
			case "not_reversible":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"reversible":false}`))
			case "timeout":
				time.Sleep(250 * time.Millisecond)
				_, _ = w.Write([]byte(`{"reversible":true}`))
			case "ok":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"reversible":true}`))
			}
		case "/act":
			forwardsCalled.Add(1)
			_, _ = w.Write([]byte(`{"applied":true}`))
		case "/undo":
			_, _ = w.Write([]byte(`{"reverted":true}`))
		}
	}))
	defer ts.Close()

	manifests := map[string]*ocs.Manifest{
		"billing.charge": {
			Metadata: ocs.Metadata{Name: "billing.charge"},
			Spec: ocs.Spec{
				Driver:        ocs.DriverHTTP,
				Reversibility: ocs.ReversibilityReversible,
				CredentialRef: testCredRef,
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: http.MethodPost, URL: ts.URL + "/act"},
				Compensate:    &ocs.Operation{TimeoutMs: 1000, Method: http.MethodPost, URL: ts.URL + "/undo"},
				UndoPreflight: &ocs.UndoPreflightConfig{
					Method:         http.MethodGet,
					URL:            ts.URL + "/precheck",
					Headers:        map[string]string{"Authorization": "Bearer {{ .secret.value }}"},
					ExpectedStatus: []int{200},
					Timeout:        "80ms",
					Assertions:     []ocs.StateGuardPredicate{{Path: "$.reversible", Equals: true}},
				},
			},
		},
	}

	exec := setupGuardExecutor(t, manifests, filepath.Join(t.TempDir(), "precheck.db"))
	ctx := context.Background()

	// 1. Revoked undo permissions (403) must block BEFORE forward is called and scrub secret!
	_, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_403", AgentID: "a1", ToolName: "billing.charge"})
	var ge *GateError
	if !errors.As(err, &ge) || !strings.Contains(ge.Reason, "UNDO_PRECHECK_FAILED") {
		t.Fatalf("expected UNDO_PRECHECK_FAILED GateError on 403, got %v", err)
	}
	if strings.Contains(ge.Reason, "tok_live_guard_secret_999") {
		t.Fatalf("secret leaked in UNDO_PRECHECK_FAILED GateError reason: %s", ge.Reason)
	}
	if forwardsCalled.Load() != 0 {
		t.Fatalf("expected 0 forward calls on 403 undo_preflight, got %d", forwardsCalled.Load())
	}

	// 2. Non-reversible state must block at AWAITING_GATE without calling forward.
	mu.Lock()
	precheckMode = "not_reversible"
	mu.Unlock()
	_, err = exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_nonrev", AgentID: "a1", ToolName: "billing.charge"})
	if !errors.As(err, &ge) || !strings.Contains(ge.Reason, "UNDO_PRECHECK_FAILED") {
		t.Fatalf("expected UNDO_PRECHECK_FAILED on false assertion, got %v", err)
	}
	if forwardsCalled.Load() != 0 {
		t.Fatalf("expected 0 forward calls on failed assertion, got %d", forwardsCalled.Load())
	}

	// 3. Timeout must fail closed into AWAITING_GATE without calling forward.
	mu.Lock()
	precheckMode = "timeout"
	mu.Unlock()
	_, err = exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_to", AgentID: "a1", ToolName: "billing.charge"})
	if !errors.As(err, &ge) || !strings.Contains(ge.Reason, "UNDO_PRECHECK_FAILED") {
		t.Fatalf("expected UNDO_PRECHECK_FAILED on timeout, got %v", err)
	}
	if forwardsCalled.Load() != 0 {
		t.Fatalf("expected 0 forward calls on undo_preflight timeout, got %d", forwardsCalled.Load())
	}

	// 4. Valid undo_preflight commits forward cleanly.
	mu.Lock()
	precheckMode = "ok"
	mu.Unlock()
	res, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_ok", AgentID: "a1", ToolName: "billing.charge"})
	if err != nil || res.State != saga.StateCommitted {
		t.Fatalf("expected COMMITTED when undo_preflight passes, got res=%+v err=%v", res, err)
	}
	if forwardsCalled.Load() != 1 {
		t.Fatalf("expected 1 forward call, got %d", forwardsCalled.Load())
	}
}

func TestUndoableUntilBoundariesAndExpiredWindowLeftovers(t *testing.T) {
	var (
		mu          sync.Mutex
		orderStatus = "confirmed"
		undoCalled  atomic.Int64
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		st := orderStatus
		mu.Unlock()
		switch r.URL.Path {
		case "/probe":
			w.Header().Set("Content-Type", "application/json")
			if st == "missing" {
				_, _ = w.Write([]byte(`{"order":{}}`))
				return
			}
			_, _ = w.Write([]byte(`{"order":{"status":"` + st + `"}}`))
		case "/act":
			_, _ = w.Write([]byte(`{"created":true}`))
		case "/undo":
			undoCalled.Add(1)
			_, _ = w.Write([]byte(`{"cancelled":true}`))
		}
	}))
	defer ts.Close()

	manifests := map[string]*ocs.Manifest{
		"order.reserve": {
			Metadata: ocs.Metadata{Name: "order.reserve"},
			Spec: ocs.Spec{
				Driver:        ocs.DriverHTTP,
				Reversibility: ocs.ReversibilityReversible,
				Preflight:     &ocs.Operation{TimeoutMs: 1000, Method: http.MethodGet, URL: ts.URL + "/probe"},
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: http.MethodPost, URL: ts.URL + "/act"},
				Compensate:    &ocs.Operation{TimeoutMs: 1000, Method: http.MethodDelete, URL: ts.URL + "/undo"},
				UndoableUntil: &ocs.UndoableUntilConfig{
					MaxUndoWindow: "10m",
					StateGuards: []ocs.StateGuardPredicate{
						{Path: "$.order.status", AllowedValues: []any{"pending", "confirmed"}, ForbiddenValues: []any{"dispatched"}},
					},
					RemediationHint: "Escalate manual carrier stop for order {{ .input.order_id }}",
					DraftTemplate:   "Stop shipment for {{ .input.order_id }}",
				},
			},
		},
	}

	var curMu sync.Mutex
	curTime := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	exec := setupGuardExecutor(t, manifests, filepath.Join(t.TempDir(), "window.db"))
	exec.WithNowFunc(func() time.Time {
		curMu.Lock()
		defer curMu.Unlock()
		return curTime
	})

	ctx := context.Background()

	// 1. Dispatched state blocks undo with 0 undo HTTP calls and UNDO_WINDOW_EXPIRED.
	if _, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_disp", AgentID: "a1", ToolName: "order.reserve", Input: map[string]any{"order_id": "ORD-7"}}); err != nil {
		t.Fatalf("act: %v", err)
	}
	mu.Lock()
	orderStatus = "dispatched"
	mu.Unlock()
	rb, err := exec.RollbackRun(ctx, "r_disp", "ops1", "cancel")
	if err != nil {
		t.Fatalf("RollbackRun: %v", err)
	}
	if rb.Status != string(saga.RunUndoWindowExpired) || undoCalled.Load() != 0 {
		t.Fatalf("expected UNDO_WINDOW_EXPIRED with 0 undo calls, got status=%s undoCalled=%d", rb.Status, undoCalled.Load())
	}
	if rb.Leftovers == nil || rb.Leftovers.ReasonCode != "UNDO_WINDOW_EXPIRED" || len(rb.Leftovers.SideEffects) == 0 {
		t.Fatalf("expected populated UNDO_WINDOW_EXPIRED LeftoversReport, got %+v", rb.Leftovers)
	}

	// 2. Missing field must fail closed into UNDO_WINDOW_EXPIRED with 0 undo calls.
	mu.Lock()
	orderStatus = "confirmed"
	mu.Unlock()
	if _, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_miss", AgentID: "a1", ToolName: "order.reserve", Input: map[string]any{"order_id": "ORD-8"}}); err != nil {
		t.Fatalf("act2: %v", err)
	}
	mu.Lock()
	orderStatus = "missing"
	mu.Unlock()
	rb2, _ := exec.RollbackRun(ctx, "r_miss", "ops1", "cancel")
	if rb2.Status != string(saga.RunUndoWindowExpired) || undoCalled.Load() != 0 {
		t.Fatalf("expected fail-closed UNDO_WINDOW_EXPIRED on missing field, got %s (%d)", rb2.Status, undoCalled.Load())
	}

	// 3. Time window expiry via clock advance halts undo with 0 calls.
	mu.Lock()
	orderStatus = "confirmed"
	mu.Unlock()
	if _, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_exp", AgentID: "a1", ToolName: "order.reserve", Input: map[string]any{"order_id": "ORD-9"}}); err != nil {
		t.Fatalf("act3: %v", err)
	}
	curMu.Lock()
	curTime = curTime.Add(15 * time.Minute)
	curMu.Unlock()
	rb3, _ := exec.RollbackRun(ctx, "r_exp", "ops1", "late cancel")
	if rb3.Status != string(saga.RunUndoWindowExpired) || undoCalled.Load() != 0 {
		t.Fatalf("expected deadline expiry UNDO_WINDOW_EXPIRED with 0 undo calls, got %s (%d)", rb3.Status, undoCalled.Load())
	}

	// 4. Within window + confirmed status compensates cleanly.
	if _, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: "r_ok", AgentID: "a1", ToolName: "order.reserve", Input: map[string]any{"order_id": "ORD-10"}}); err != nil {
		t.Fatalf("act4: %v", err)
	}
	rb4, err := exec.RollbackRun(ctx, "r_ok", "ops1", "timely cancel")
	if err != nil || rb4.Status != string(saga.RunCompensated) || undoCalled.Load() != 1 {
		t.Fatalf("expected COMPENSATED with 1 undo call, got status=%s undoCalled=%d err=%v", rb4.Status, undoCalled.Load(), err)
	}
}

func TestToolCircuitBreakerTripsAcrossFailuresAndRestart(t *testing.T) {
	var forwardsCalled atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/act":
			forwardsCalled.Add(1)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/undo":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"Bearer tok_live_guard_secret_999 undo failed"}`))
		}
	}))
	defer ts.Close()

	manifests := map[string]*ocs.Manifest{
		"flaky.tool": {
			Metadata: ocs.Metadata{Name: "flaky.tool"},
			Spec: ocs.Spec{
				Driver:        ocs.DriverHTTP,
				Reversibility: ocs.ReversibilityReversible,
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: http.MethodPost, URL: ts.URL + "/act"},
				Compensate:    &ocs.Operation{TimeoutMs: 1000, Method: http.MethodPost, URL: ts.URL + "/undo"},
			},
		},
	}

	dbPath := filepath.Join(t.TempDir(), "breaker.db")
	exec := setupGuardExecutor(t, manifests, dbPath)
	ctx := context.Background()

	// Trigger 3 consecutive undo failures concurrently-safe.
	for i, runID := range []string{"brk_1", "brk_2", "brk_3"} {
		if _, err := exec.ExecuteToolCall(ctx, CallRequest{RunID: runID, AgentID: "a1", ToolName: "flaky.tool"}); err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
		if _, err := exec.RollbackRun(ctx, runID, "ops1", "fail undo"); err != nil {
			t.Fatalf("rollback %d error: %v", i, err)
		}
	}

	// Re-open store and new Executor (simulating daemon restart) -> 4th call must be blocked!
	execRestarted := setupGuardExecutor(t, manifests, dbPath)
	beforeForwards := forwardsCalled.Load()
	_, err := execRestarted.ExecuteToolCall(ctx, CallRequest{RunID: "brk_4", AgentID: "a1", ToolName: "flaky.tool"})
	var ge *GateError
	if !errors.As(err, &ge) || !strings.Contains(ge.Reason, "UNDO_CIRCUIT_BREAKER_OPEN") {
		t.Fatalf("expected UNDO_CIRCUIT_BREAKER_OPEN GateError after 3 failures + restart, got %v", err)
	}
	if strings.Contains(ge.Reason, "tok_live_guard_secret_999") {
		t.Fatalf("secret leaked in circuit breaker GateError: %s", ge.Reason)
	}
	if forwardsCalled.Load() != beforeForwards {
		t.Fatalf("expected 0 forwards when breaker open, got %d new calls", forwardsCalled.Load()-beforeForwards)
	}

	// Concurrent breaker access test under -race.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rid := fmt.Sprintf("conc_%d", idx)
			_, _ = execRestarted.ExecuteToolCall(ctx, CallRequest{RunID: rid, AgentID: "a1", ToolName: "flaky.tool"})
		}(g)
	}
	wg.Wait()
}

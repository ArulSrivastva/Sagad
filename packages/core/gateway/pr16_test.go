package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

func newTestSQLiteGateway(t *testing.T, manifests map[string]*ocs.Manifest, polCfg *policy.Config, authCfg gateway.AuthConfig) (*gateway.Executor, *gate.Service, *gateway.MCPHandler, ledger.LedgerStore) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "pr16.db")
	store, err := ledger.NewSQLiteStore(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.MigrateUp(context.Background()); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	rec, err := audit.NewChainRecorder([]byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}
	coord := saga.NewCoordinator(store, rec)
	pe, err := policy.NewEngine(polCfg, manifests)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	r := runner.NewRunner(runner.EnvSecretProvider{})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	mcp := gateway.NewMCPHandler(exec, manifests, nil)
	_ = authCfg
	return exec, gateSvc, mcp, store
}

func TestClientCallDeduplication(t *testing.T) {
	var mu sync.Mutex
	balance := 0
	var posts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			mu.Lock()
			bal := balance
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": bal})
			return
		}
		_ = r.ParseForm()
		amt, _ := strconv.Atoi(r.FormValue("amount"))
		mu.Lock()
		posts++
		balance += amt
		bal := balance
		id := fmt.Sprintf("cbtxn_%d", posts)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "ending_balance": bal})
	}))
	defer srv.Close()

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "stripe.customer_balance.credit", Version: "0.1.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverHTTP,
			InputSchema:   map[string]any{"type": "object"},
			Forward: &ocs.Operation{
				TimeoutMs:    2000,
				Method:       http.MethodPost,
				URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
				Headers:      map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				BodyTemplate: "amount=-{{ .input.amount_cents }}",
				Extract:      map[string]string{"balance_txn_id": "$.id"},
			},
		},
	}
	polCfg := &policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "1",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "allow", Tool: "stripe.customer_balance.credit", Action: policy.ActionAllow}},
	}
	exec, _, _, store := newTestSQLiteGateway(t, map[string]*ocs.Manifest{m.Metadata.Name: m}, polCfg, gateway.AuthConfig{})

	ctx := context.Background()
	res1, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
		RunID:         "run_dedup",
		AgentID:       "agent_a",
		ToolName:      m.Metadata.Name,
		ClientCallKey: "call_same_45",
		Input:         map[string]any{"customer_id": "cus_1", "amount_cents": 4500},
	})
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	res2, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
		RunID:         "run_dedup",
		AgentID:       "agent_a",
		ToolName:      m.Metadata.Name,
		ClientCallKey: "call_same_45",
		Input:         map[string]any{"customer_id": "cus_1", "amount_cents": 4500},
	})
	if err != nil {
		t.Fatalf("second call (dedup replay): %v", err)
	}
	if res1.StepSeq != res2.StepSeq || res1.StepSeq != 1 {
		t.Fatalf("expected same step_seq=1, got %d and %d", res1.StepSeq, res2.StepSeq)
	}
	mu.Lock()
	bal, cnt := balance, posts
	mu.Unlock()
	if bal != -4500 || cnt != 1 {
		t.Fatalf("expected balance=-4500 posts=1, got balance=%d posts=%d", bal, cnt)
	}

	// Reusing the same key with different arguments must fail with ErrIdempotencyConflict.
	_, err = exec.ExecuteToolCall(ctx, gateway.CallRequest{
		RunID:         "run_dedup",
		AgentID:       "agent_a",
		ToolName:      m.Metadata.Name,
		ClientCallKey: "call_same_45",
		Input:         map[string]any{"customer_id": "cus_1", "amount_cents": 9999},
	})
	if !errors.Is(err, gateway.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	var steps []*ledger.Step
	_ = store.WithTx(ctx, func(tx ledger.Tx) error {
		steps, _ = tx.ListSteps(ctx, "run_dedup")
		return nil
	})
	if len(steps) != 1 {
		t.Fatalf("expected 1 persisted step, got %d", len(steps))
	}
}

func TestGateExpiryAndPreSnapshotDrift(t *testing.T) {
	var mu sync.Mutex
	statusVal := "delivered"
	var forwardCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": statusVal})
			return
		}
		forwardCalls++
		statusVal = "disputed"
		_ = json.NewEncoder(w).Encode(map[string]any{"status": statusVal})
	}))
	defer srv.Close()

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "order.update", Version: "0.1.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverHTTP,
			GatePolicy:    &ocs.GatePolicy{RequireApproval: true, Timeout: "50ms"},
			InputSchema:   map[string]any{"type": "object"},
			Preflight: &ocs.Operation{
				TimeoutMs: 2000,
				Method:    http.MethodGet,
				URL:       srv.URL + "/order",
				Extract:   map[string]string{"status": "$.status"},
			},
			Forward: &ocs.Operation{
				TimeoutMs: 2000,
				Method:    http.MethodPost,
				URL:       srv.URL + "/order",
			},
		},
	}
	polCfg := &policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "1",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "gate", Tool: "order.update", Action: policy.ActionGateApproval}},
	}
	exec, gateSvc, _, _ := newTestSQLiteGateway(t, map[string]*ocs.Manifest{m.Metadata.Name: m}, polCfg, gateway.AuthConfig{})
	ctx := context.Background()

	// Case 1: Mutate row while gated -> ApproveStep must fail with ErrDriftDetected.
	_, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{RunID: "run_drift", AgentID: "a1", ToolName: m.Metadata.Name, Input: map[string]any{}})
	var ge *gateway.GateError
	if !errors.As(err, &ge) || ge.ExpiresAt == "" {
		t.Fatalf("expected GateError with expires_at, got %v", err)
	}
	mu.Lock()
	statusVal = "cancelled_externally"
	mu.Unlock()
	if err := gateSvc.ApproveStep(ctx, "run_drift", 1, "op1", "approve"); !errors.Is(err, runner.ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on drifted pre-snapshot, got %v", err)
	}
	mu.Lock()
	if forwardCalls != 0 {
		t.Fatalf("expected 0 forward calls after drift, got %d", forwardCalls)
	}
	mu.Unlock()

	// Case 2: Approve after gate_expires_at -> ErrGateExpired.
	_, err = exec.ExecuteToolCall(ctx, gateway.CallRequest{RunID: "run_exp", AgentID: "a1", ToolName: m.Metadata.Name, Input: map[string]any{}})
	if !errors.As(err, &ge) {
		t.Fatalf("expected GateError, got %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if err := gateSvc.ApproveStep(ctx, "run_exp", 1, "op1", "too late"); !errors.Is(err, gate.ErrGateExpired) {
		t.Fatalf("expected ErrGateExpired, got %v", err)
	}
}

func TestDualEraMCPAndPerAgentTokens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))
	defer srv.Close()

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "demo.noop", Version: "0.1.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverHTTP,
			InputSchema:   map[string]any{"type": "object"},
			Forward:       &ocs.Operation{TimeoutMs: 2000, Method: http.MethodPost, URL: srv.URL + "/ok"},
		},
	}
	polCfg := &policy.Config{
		APIVersion:    "policy.sagad.io/v1alpha1",
		Version:       "1",
		DefaultAction: "deny",
		Rules:         []policy.Rule{{ID: "allow", Tool: "demo.noop", Action: policy.ActionAllow}},
	}
	tokens, err := gateway.ParseAgentTokens("support-bot=tok_support,billing-bot=tok_billing")
	if err != nil {
		t.Fatalf("ParseAgentTokens: %v", err)
	}
	authCfg := gateway.AuthConfig{AgentTokens: tokens, OperatorToken: "tok_op"}
	if err := authCfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	_, _, mcp, _ := newTestSQLiteGateway(t, map[string]*ocs.Manifest{m.Metadata.Name: m}, polCfg, authCfg)
	httpSrv := httptest.NewServer(authCfg.AgentAuthMiddleware(mcp))
	defer httpSrv.Close()

	// Legacy initialize handshake (2025-11-25) without SEP-2243 headers.
	reqBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewBufferString(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok_support")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	sid := resp.Header.Get(gateway.HeaderMCPSessionID)
	runID := resp.Header.Get(gateway.HeaderRunID)
	if sid == "" || runID == "" {
		t.Fatalf("expected Mcp-Session-Id and X-Sagad-Run-ID headers, got sid=%q run=%q", sid, runID)
	}

	// Ensure support-bot actually owns the run first.
	callBody := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"demo.noop","arguments":{}}}`
	var rpcErr struct {
		Error struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	ownReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewBufferString(callBody))
	ownReq.Header.Set("Content-Type", "application/json")
	ownReq.Header.Set("Authorization", "Bearer tok_support")
	ownReq.Header.Set(gateway.HeaderMCPSessionID, sid)
	ownResp, err := http.DefaultClient.Do(ownReq)
	if err != nil {
		t.Fatalf("owner call: %v", err)
	}
	var callOut struct {
		Result struct {
			Content           []map[string]any `json:"content"`
			StructuredContent map[string]any   `json:"structuredContent"`
			IsError           bool             `json:"isError"`
		} `json:"result"`
	}
	_ = json.NewDecoder(ownResp.Body).Decode(&callOut)
	_ = ownResp.Body.Close()
	if len(callOut.Result.Content) != 1 || callOut.Result.IsError {
		t.Fatalf("expected valid CallToolResult, got %+v", callOut)
	}

	// Now billing-bot hijacking support-bot's owned run must fail with -32005.
	hijackReq, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/mcp", bytes.NewBufferString(callBody))
	hijackReq.Header.Set("Content-Type", "application/json")
	hijackReq.Header.Set("Authorization", "Bearer tok_billing")
	hijackReq.Header.Set(gateway.HeaderProtocolVersion, gateway.MCPProtocolVersion)
	hijackReq.Header.Set(gateway.HeaderMCPMethod, "tools/call")
	hijackReq.Header.Set(gateway.HeaderMCPName, "demo.noop")
	hijackReq.Header.Set(gateway.HeaderRunID, runID)
	hijackResp, err := http.DefaultClient.Do(hijackReq)
	if err != nil {
		t.Fatalf("hijack2: %v", err)
	}
	_ = json.NewDecoder(hijackResp.Body).Decode(&rpcErr)
	_ = hijackResp.Body.Close()
	if hijackResp.StatusCode != http.StatusForbidden || rpcErr.Error.Code != gateway.CodeRunOwnerMismatch {
		t.Fatalf("expected 403 / -32005 RUN_OWNER_MISMATCH, got status=%d code=%d", hijackResp.StatusCode, rpcErr.Error.Code)
	}
}

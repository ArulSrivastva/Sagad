package gateway_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/policy"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestMCPCompliancePrincipalSeparationAndEndToEndRollback(t *testing.T) {
	ctx := context.Background()
	const (
		agentToken    = "agent-tok-secret"
		operatorToken = "operator-tok-secret"
	)
	signingKey := []byte("sagad-gateway-test-key-32-bytes!!")

	// Mock Stripe server supporting balance credits + idempotency.
	var stripeMu sync.Mutex
	balance := 0
	applied := map[string]map[string]any{}
	stripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripeMu.Lock()
		defer stripeMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": balance})
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if cached, ok := applied[key]; ok {
			_ = json.NewEncoder(w).Encode(cached)
			return
		}
		_ = r.ParseForm()
		amt, _ := strconv.Atoi(r.FormValue("amount"))
		balance += amt
		resp := map[string]any{"id": fmt.Sprintf("cbtxn_%d", len(applied)+1), "ending_balance": balance}
		applied[key] = resp
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer stripeSrv.Close()

	// Mock Email Webhook server (must receive 0 calls after rollback).
	var emailHits atomic.Int64
	emailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		emailHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer emailSrv.Close()

	manifests := map[string]*ocs.Manifest{
		"stripe.customer_balance.credit": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "stripe.customer_balance.credit", Version: "0.1.0", Description: "Credit balance"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverHTTP,
				InputSchema:   map[string]any{"type": "object", "required": []any{"customer_id", "amount_cents"}},
				Preflight: &ocs.Operation{
					TimeoutMs: 2000, Method: "GET", URL: stripeSrv.URL + "/v1/customers/{{ .input.customer_id }}",
					Extract: map[string]string{"prior_balance": "$.balance"},
				},
				Forward: &ocs.Operation{
					TimeoutMs: 2000, Method: "POST", URL: stripeSrv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
					Headers:      map[string]string{"Idempotency-Key": "{{ .tx.forward_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"},
					BodyTemplate: "amount=-{{ .input.amount_cents }}",
					Extract:      map[string]string{"ending_balance": "$.ending_balance"},
				},
				Compensate: &ocs.Operation{
					TimeoutMs: 2000, Method: "POST", URL: stripeSrv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
					Headers:      map[string]string{"Idempotency-Key": "{{ .tx.compensate_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"},
					BodyTemplate: "amount={{ .input.amount_cents }}",
				},
				DriftCheck: &ocs.DriftCheck{Mode: "strict_cas", Expression: "current.prior_balance == forward.ending_balance"},
			},
		},
		"webhook.customer_email.send": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.customer_email.send", Version: "0.1.0", Description: "Email webhook"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityDelayedRecall,
				Driver:        ocs.DriverHTTP,
				RecallWindow:  "30s",
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: emailSrv.URL},
			},
		},
		"stripe.refund.create": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "stripe.refund.create", Version: "0.1.0", Description: "Irreversible refund"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityIrreversible,
				Driver:        ocs.DriverHTTP,
				GatePolicy:    &ocs.GatePolicy{RequireApproval: true},
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: stripeSrv.URL + "/v1/refunds"},
			},
		},
	}

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "gw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	rec, err := audit.NewChainRecorder(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	pe, err := policy.NewEngine(policy.DefaultFailClosedPolicy(), manifests)
	if err != nil {
		t.Fatal(err)
	}
	compRunner := runner.NewRunner(runner.MapSecretProvider{})
	compRunner.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, compRunner, gateSvc, manifests)

	authCfg := gateway.AuthConfig{AgentToken: agentToken, OperatorToken: operatorToken}
	if err := authCfg.Validate(); err != nil {
		t.Fatal(err)
	}

	mcpSrv := httptest.NewServer(authCfg.AgentAuthMiddleware(gateway.NewMCPHandler(exec, manifests, []string{"https://trusted.local"})))
	defer mcpSrv.Close()

	// Start Admin gRPC server on ephemeral localhost port.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.UnaryInterceptor(authCfg.AdminUnaryInterceptor()))
	gateway.RegisterAdminServer(grpcSrv, gateway.NewAdminServer(store, exec, gateSvc, signingKey))
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	cc, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()
	adminClient := gateway.NewAdminClient(cc)

	postMCP := func(body map[string]any, headers map[string]string) (*http.Response, map[string]any) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, mcpSrv.URL+"/mcp", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+agentToken)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp, out
	}

	// 1. server/discover
	resp, out := postMCP(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "server/discover"}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "server/discover",
	})
	if resp.StatusCode != http.StatusOK || out["result"] == nil {
		t.Fatalf("server/discover failed: status=%d body=%v", resp.StatusCode, out)
	}

	// 2. tools/list returns cacheScope: "private"
	resp, out = postMCP(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/list",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list status=%d", resp.StatusCode)
	}
	tools := out["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 || tools[0].(map[string]any)["cacheScope"] != "private" {
		t.Fatalf("unexpected tools/list: %+v", tools)
	}

	// 3. Invalid Origin -> 403
	resp, _ = postMCP(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/list",
		"Origin":                      "https://evil.example",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid origin status=%d, want 403", resp.StatusCode)
	}

	// 4. Mismatched Mcp-Name -> HTTP 400 + -32020
	resp, out = postMCP(map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "stripe.refund.create"}}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/call",
		gateway.HeaderMCPName:         "wrong.name",
	})
	if resp.StatusCode != http.StatusBadRequest || int(out["error"].(map[string]any)["code"].(float64)) != gateway.CodeHeaderMismatch {
		t.Fatalf("header mismatch got status=%d body=%v", resp.StatusCode, out)
	}

	// 5. Unbound tool -> -32002 POLICY_DENIED
	resp, out = postMCP(map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "unbound.tool"}}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/call",
		gateway.HeaderMCPName:         "unbound.tool",
		gateway.HeaderRunID:           "run_unbound",
	})
	if int(out["error"].(map[string]any)["code"].(float64)) != gateway.CodePolicyDenied {
		t.Fatalf("unbound tool got status=%d body=%v", resp.StatusCode, out)
	}

	// 6. Full live E2E run:
	//    Step 1: stripe.customer_balance.credit (base64 Mcp-Name sentinel test) -> COMMITTED (-4500)
	b64Name := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("stripe.customer_balance.credit")) + "?="
	resp, out = postMCP(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "stripe.customer_balance.credit", "arguments": map[string]any{"customer_id": "cus_1", "amount_cents": 4500}},
	}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/call",
		gateway.HeaderMCPName:         b64Name,
		gateway.HeaderRunID:           "run_e2e",
	})
	if resp.StatusCode != http.StatusOK || balance != -4500 {
		t.Fatalf("step 1 failed: status=%d balance=%d body=%v", resp.StatusCode, balance, out)
	}

	//    Step 2: webhook.customer_email.send -> OUTBOX_HELD (0 emails sent)
	resp, out = postMCP(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "webhook.customer_email.send", "arguments": map[string]any{}},
	}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/call",
		gateway.HeaderMCPName:         "webhook.customer_email.send",
		gateway.HeaderRunID:           "run_e2e",
	})
	if resp.StatusCode != http.StatusOK || emailHits.Load() != 0 {
		t.Fatalf("step 2 failed: status=%d emails=%d body=%v", resp.StatusCode, emailHits.Load(), out)
	}

	//    Step 3: stripe.refund.create -> -32003 AWAITING_GATE
	resp, out = postMCP(map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{"name": "stripe.refund.create", "arguments": map[string]any{}},
	}, map[string]string{
		gateway.HeaderProtocolVersion: gateway.MCPProtocolVersion,
		gateway.HeaderMCPMethod:       "tools/call",
		gateway.HeaderMCPName:         "stripe.refund.create",
		gateway.HeaderRunID:           "run_e2e",
	})
	if int(out["error"].(map[string]any)["code"].(float64)) != gateway.CodeAwaitingGate {
		t.Fatalf("step 3 expected -32003 AWAITING_GATE, got status=%d body=%v", resp.StatusCode, out)
	}

	// 7. Principal separation: agent token MUST be rejected on Admin gRPC
	agentCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+agentToken))
	if _, err := adminClient.RollbackRun(agentCtx, &gateway.RollbackRunRequest{RunID: "run_e2e"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for agent token on Admin gRPC, got %v", err)
	}

	// 8. Operator rejects step 3 (triggers auto_rollback) -> cancels step 2 (0 emails), restores Stripe balance to 0
	opCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+operatorToken))
	if _, err := adminClient.RejectStep(opCtx, &gateway.StepDecisionRequest{
		RunID: "run_e2e", StepSeq: 3, OperatorID: "op_alice", Reason: "prompt_injection_detected",
	}); err != nil {
		t.Fatalf("RejectStep: %v", err)
	}
	if balance != 0 {
		t.Fatalf("expected Stripe balance restored to 0 after rollback, got %d", balance)
	}
	if emailHits.Load() != 0 {
		t.Fatalf("expected 0 emails dispatched after rollback, got %d", emailHits.Load())
	}

	// 9. VerifyAudit over Admin gRPC returns Valid: true
	va, err := adminClient.VerifyAudit(opCtx, &gateway.VerifyAuditRequest{RunID: "run_e2e"})
	if err != nil || !va.Valid || va.EventCount == 0 {
		t.Fatalf("VerifyAudit failed: resp=%+v err=%v", va, err)
	}
}

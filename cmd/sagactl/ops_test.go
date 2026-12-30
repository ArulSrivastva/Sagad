package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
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
)

type opsEnv struct {
	mcpURL        string
	adminAddr     string
	agentToken    string
	operatorToken string
	balance       *int
	mu            *sync.Mutex
	emailHits     *atomic.Int64
}

func startOpsEnv(t *testing.T) *opsEnv {
	t.Helper()
	ctx := context.Background()
	agentToken := "ops-agent-" + "fixture"
	operatorToken := "ops-operator-" + "fixture"
	signingKey := []byte("sagad-ops-test-signing-key-32byte")

	var mu sync.Mutex
	balance := 0
	applied := map[string]map[string]any{}
	stripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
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
	t.Cleanup(stripeSrv.Close)

	var emailHits atomic.Int64
	emailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		emailHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(emailSrv.Close)

	manifests := map[string]*ocs.Manifest{
		"stripe.customer_balance.credit": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "stripe.customer_balance.credit", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverHTTP,
				InputSchema:   map[string]any{"type": "object", "required": []any{"customer_id", "amount_cents"}},
				Preflight:     &ocs.Operation{TimeoutMs: 2000, Method: "GET", URL: stripeSrv.URL + "/v1/customers/{{ .input.customer_id }}", Extract: map[string]string{"prior_balance": "$.balance"}},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: stripeSrv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions", Headers: map[string]string{"Idempotency-Key": "{{ .tx.forward_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"}, BodyTemplate: "amount=-{{ .input.amount_cents }}", Extract: map[string]string{"ending_balance": "$.ending_balance"}},
				Compensate:    &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: stripeSrv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions", Headers: map[string]string{"Idempotency-Key": "{{ .tx.compensate_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"}, BodyTemplate: "amount={{ .input.amount_cents }}"},
				DriftCheck:    &ocs.DriftCheck{Mode: "strict_cas", Expression: "current.prior_balance == forward.ending_balance"},
			},
		},
		"webhook.customer_email.send": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.customer_email.send", Version: "0.1.0"},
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
			Metadata:   ocs.Metadata{Name: "stripe.refund.create", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityIrreversible,
				Driver:        ocs.DriverHTTP,
				GatePolicy:    &ocs.GatePolicy{RequireApproval: true},
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: stripeSrv.URL + "/v1/refunds"},
			},
		},
	}

	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "ops.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	rec, err := audit.NewChainRecorder(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	pe, err := policy.NewEngine(policy.DefaultFailClosedPolicy(), manifests)
	if err != nil {
		t.Fatal(err)
	}
	r := runner.NewRunner(runner.MapSecretProvider{})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

	authCfg := gateway.AuthConfig{AgentToken: agentToken, OperatorToken: operatorToken}
	mcpSrv := httptest.NewServer(authCfg.AgentAuthMiddleware(gateway.NewMCPHandler(exec, manifests, nil)))
	t.Cleanup(mcpSrv.Close)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.UnaryInterceptor(authCfg.AdminUnaryInterceptor()))
	gateway.RegisterAdminServer(grpcSrv, gateway.NewAdminServer(store, exec, gateSvc, signingKey))
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	return &opsEnv{
		mcpURL:        mcpSrv.URL + "/mcp",
		adminAddr:     lis.Addr().String(),
		agentToken:    agentToken,
		operatorToken: operatorToken,
		balance:       &balance,
		mu:            &mu,
		emailHits:     &emailHits,
	}
}

func (e *opsEnv) callMCP(t *testing.T, runID, tool string, args map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": tool, "arguments": args},
	})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, e.mcpURL, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.agentToken)
	req.Header.Set("MCP-Protocol-Version", gateway.MCPProtocolVersion)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", tool)
	req.Header.Set("X-Sagad-Run-ID", runID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

func TestOperatorCLILifecycle(t *testing.T) {
	env := startOpsEnv(t)
	t.Setenv("SAGAD_OPERATOR_TOKEN", env.operatorToken)

	env.callMCP(t, "run_ops_1", "stripe.customer_balance.credit", map[string]any{"customer_id": "cus_1", "amount_cents": 4500})
	env.callMCP(t, "run_ops_1", "webhook.customer_email.send", map[string]any{})
	env.callMCP(t, "run_ops_1", "stripe.refund.create", map[string]any{})

	// runs list
	var stdout, stderr bytes.Buffer
	if code := run([]string{"runs", "list", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 0 {
		t.Fatalf("runs list exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "run_ops_1") {
		t.Fatalf("expected run_ops_1 in output: %s", stdout.String())
	}

	// diff
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"diff", "run_ops_1", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 0 {
		t.Fatalf("diff exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "AWAITING_GATE") {
		t.Fatalf("expected AWAITING_GATE in diff: %s", stdout.String())
	}

	// reject step 3 (triggers auto_rollback)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"reject", "run_ops_1", "3", "--reason", "prompt_injection", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 0 {
		t.Fatalf("reject exit=%d stderr=%s", code, stderr.String())
	}

	// verify audit remotely
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"audit", "verify", "run_ops_1", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 0 {
		t.Fatalf("remote audit verify exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Drift + DLQ flow -> rollback must exit 2
	env.callMCP(t, "run_drift", "stripe.customer_balance.credit", map[string]any{"customer_id": "cus_2", "amount_cents": 2000})
	env.mu.Lock()
	*env.balance = -9999
	env.mu.Unlock()

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"rollback", "run_drift", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 on PARTIALLY_COMPENSATED, got %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"dlq", "list", "--admin-addr", env.adminAddr, "--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("dlq list exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "run_drift:1:dlq") {
		t.Fatalf("expected run_drift:1:dlq in DLQ list: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"dlq", "inspect", "run_drift:1:dlq", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 0 {
		t.Fatalf("dlq inspect exit=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"dlq", "resolve", "run_drift:1:dlq", "--note", "manual fix", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 0 {
		t.Fatalf("dlq resolve exit=%d stderr=%s", code, stderr.String())
	}

	// Auth failure: agent token must be rejected on Admin gRPC (exit 1)
	t.Setenv("SAGAD_OPERATOR_TOKEN", env.agentToken)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"rollback", "run_ops_1", "--admin-addr", env.adminAddr}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit code 1 for agent token on rollback, got %d", code)
	}
}

func TestListFormats(t *testing.T) {
	env := startOpsEnv(t)
	t.Setenv("SAGAD_OPERATOR_TOKEN", env.operatorToken)
	for _, group := range []string{"runs", "dlq"} {
		for _, tc := range []struct {
			name          string
			args          []string
			json, invalid bool
		}{
			{"default", nil, false, false},
			{"table", []string{"--format", "table"}, false, false},
			{"json", []string{"--format=json"}, true, false},
			{"legacy", []string{"--json"}, true, false},
			{"explicit", []string{"--json", "--format=table"}, false, false},
			{"invalid", []string{"--format=xml"}, false, true},
		} {
			t.Run(group+"/"+tc.name, func(t *testing.T) {
				var out, stderr bytes.Buffer
				code := run(append([]string{group, "list", "--admin-addr", env.adminAddr}, tc.args...), &out, &stderr)
				if tc.invalid {
					if code == 0 || !strings.Contains(stderr.String(), "invalid --format") {
						t.Fatalf("code=%d stderr=%s", code, &stderr)
					}
					return
				}
				if code != 0 || out.Len() == 0 || json.Valid(out.Bytes()) != tc.json {
					t.Fatalf("code=%d out=%s stderr=%s", code, &out, &stderr)
				}
			})
		}
	}
}

package chaos_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/gateway"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

func buildSagadBinary(t *testing.T) string {
	t.Helper()
	name := "sagad"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/sagad")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build sagad binary: %v\n%s", err, string(out))
	}
	return binPath
}

func freePort(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()
	return addr
}

type daemonProc struct {
	cmd       *exec.Cmd
	agentAddr string
	adminAddr string
}

func startDaemon(t *testing.T, bin, dbPath, manifestsDir, agentTok, opTok, auditKey string) *daemonProc {
	t.Helper()
	agentAddr := freePort(t)
	adminAddr := freePort(t)

	cmd := exec.Command(
		bin,
		"--db-driver", "sqlite",
		"--db-dsn", dbPath,
		"--manifests", manifestsDir,
		"--agent-addr", agentAddr,
		"--admin-addr", adminAddr,
		"--allow-private-network",
		"--lease-ttl", "150ms",
		"--reaper-interval", "80ms",
	)
	cmd.Env = append(os.Environ(),
		"SAGAD_AGENT_TOKEN="+agentTok,
		"SAGAD_OPERATOR_TOKEN="+opTok,
		"SAGAD_AUDIT_KEY="+auditKey,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sagad: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + agentAddr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return &daemonProc{cmd: cmd, agentAddr: agentAddr, adminAddr: adminAddr}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	t.Fatalf("sagad failed to become healthy on %s", agentAddr)
	return nil
}

// killAndWait terminates the daemon cross-platform and ALWAYS waits for exit so
// Windows releases SQLite WAL file locks before restart or TempDir cleanup.
func (d *daemonProc) killAndWait() {
	if d == nil || d.cmd == nil || d.cmd.Process == nil {
		return
	}
	_ = d.cmd.Process.Kill()
	_ = d.cmd.Wait()
}

func callMCPTool(agentAddr, agentTok, runID, tool string, args map[string]any) (*http.Response, error) {
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": tool, "arguments": args},
	})
	req, _ := http.NewRequest(http.MethodPost, "http://"+agentAddr+"/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+agentTok)
	req.Header.Set("MCP-Protocol-Version", gateway.MCPProtocolVersion)
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", tool)
	req.Header.Set("X-Sagad-Run-ID", runID)
	return http.DefaultClient.Do(req)
}

func dialAdmin(t *testing.T, addr string) (*grpc.ClientConn, *gateway.AdminClient) {
	t.Helper()
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	return cc, gateway.NewAdminClient(cc)
}

func writeChaosManifests(t *testing.T, stripeURL, webhookURL string) string {
	t.Helper()
	dir := t.TempDir()
	stripeYAML := fmt.Sprintf(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: stripe.customer_balance.credit
  version: 0.1.0
spec:
  reversibility: reversible
  driver: http
  inputSchema:
    type: object
    required: ["customer_id", "amount_cents"]
  preflight:
    timeoutMs: 3000
    method: GET
    url: "%s/v1/customers/{{ .input.customer_id }}"
    headers:
      Idempotency-Key: "{{ .tx.forward_idempotency_key }}"
    extract:
      prior_balance: "$.balance"
      ending_balance: "$.ending_balance"
      applied: "$.applied"
  forward:
    timeoutMs: 3000
    method: POST
    url: "%s/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.forward_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount=-{{ .input.amount_cents }}"
    extract:
      ending_balance: "$.ending_balance"
  compensate:
    timeoutMs: 3000
    method: POST
    url: "%s/v1/customers/{{ .input.customer_id }}/balance_transactions"
    headers:
      Idempotency-Key: "{{ .tx.compensate_idempotency_key }}"
      Content-Type: "application/x-www-form-urlencoded"
    bodyTemplate: "amount={{ .input.amount_cents }}"
  driftCheck:
    mode: strict_cas
    expression: "current.prior_balance == forward.ending_balance"
`, stripeURL, stripeURL, stripeURL)

	webhookYAML := fmt.Sprintf(`apiVersion: ocs.sagad.io/v1alpha1
kind: Compensator
metadata:
  name: webhook.customer_email.send
  version: 0.1.0
spec:
  reversibility: delayed_recall
  driver: http
  recallWindow: 5s
  inputSchema:
    type: object
  forward:
    timeoutMs: 2000
    method: POST
    url: "%s/webhook/email"
`, webhookURL)

	if err := os.WriteFile(filepath.Join(dir, "stripe.yaml"), []byte(stripeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "webhook.yaml"), []byte(webhookYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestChaosCrashRecoveryZeroDuplicateMutations(t *testing.T) {
	bin := buildSagadBinary(t)
	agentTok := "chaos-agent-" + "fixture"
	opTok := "chaos-operator-" + "fixture"
	auditKey := "chaos-audit-signing-key-32-bytes!"

	var mu sync.Mutex
	balance := 0
	uniqueMutations := 0
	applied := map[string]map[string]any{}
	var stallNext atomic.Bool
	hitCh := make(chan struct{}, 1)
	commitDoneCh := make(chan struct{}, 1)

	stripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			mu.Lock()
			bal := balance
			key := r.Header.Get("Idempotency-Key")
			cached, ok := applied[key]
			mu.Unlock()
			resp := map[string]any{"balance": bal, "applied": ok, "ending_balance": bal}
			if ok {
				if eb, hasEB := cached["ending_balance"]; hasEB {
					resp["ending_balance"] = eb
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		if stallNext.CompareAndSwap(true, false) {
			select {
			case hitCh <- struct{}{}:
			default:
			}
			time.Sleep(250 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		key := r.Header.Get("Idempotency-Key")
		if cached, ok := applied[key]; ok {
			_ = json.NewEncoder(w).Encode(cached)
			return
		}
		_ = r.ParseForm()
		amt, _ := strconv.Atoi(r.FormValue("amount"))
		balance += amt
		uniqueMutations++
		resp := map[string]any{"id": fmt.Sprintf("cbtxn_%d", uniqueMutations), "ending_balance": balance}
		applied[key] = resp
		select {
		case commitDoneCh <- struct{}{}:
		default:
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer stripeSrv.Close()

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	manifestsDir := writeChaosManifests(t, stripeSrv.URL, webhookSrv.URL)
	dbPath := filepath.Join(t.TempDir(), "chaos.db")

	const iterations = 20
	const amount = 100
	opCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+opTok))

	for i := 1; i <= iterations; i++ {
		runID := fmt.Sprintf("chaos_run_%02d", i)
		proc := startDaemon(t, bin, dbPath, manifestsDir, agentTok, opTok, auditKey)

		// Drain any prior signal.
		select {
		case <-hitCh:
		default:
		}
		select {
		case <-commitDoneCh:
		default:
		}
		stallNext.Store(true)

		reqDone := make(chan struct{})
		go func() {
			defer close(reqDone)
			resp, err := callMCPTool(proc.agentAddr, agentTok, runID, "stripe.customer_balance.credit", map[string]any{
				"customer_id":  "cus_chaos",
				"amount_cents": amount,
			})
			if err == nil {
				_ = resp.Body.Close()
			}
		}()

		select {
		case <-hitCh:
		case <-time.After(5 * time.Second):
			proc.killAndWait()
			t.Fatalf("iteration %d: request never hit mock Stripe", i)
		}

		proc.killAndWait()
		<-reqDone
		// Wait for the stalled mock Stripe mutation to finish writing before reconciliation.
		select {
		case <-commitDoneCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("iteration %d: stalled mock Stripe mutation never finished", i)
		}

		// Restart sagad on the exact same SQLite WAL DB and let lease reaper converge.
		recovered := startDaemon(t, bin, dbPath, manifestsDir, agentTok, opTok, auditKey)
		cc, admin := dialAdmin(t, recovered.adminAddr)

		convergeDeadline := time.Now().Add(5 * time.Second)
		converged := false
		for time.Now().Before(convergeDeadline) {
			diff, err := admin.GetRunDiff(opCtx, &gateway.GetRunDiffRequest{RunID: runID})
			if err == nil && len(diff.Steps) == 1 && diff.Steps[0].State == "COMMITTED" {
				converged = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !converged {
			lastDiff, lastErr := admin.GetRunDiff(opCtx, &gateway.GetRunDiffRequest{RunID: runID})
			_ = cc.Close()
			recovered.killAndWait()
			t.Fatalf("iteration %d: run %s did not converge to COMMITTED (diff=%+v err=%v)", i, runID, lastDiff, lastErr)
		}

		mu.Lock()
		bal := balance
		mu.Unlock()
		if bal != -amount {
			_ = cc.Close()
			recovered.killAndWait()
			t.Fatalf("iteration %d: expected balance -%d (zero duplicates), got %d", i, amount, bal)
		}

		// Roll back cleanly to 0 and verify HMAC audit chain.
		rb, err := admin.RollbackRun(opCtx, &gateway.RollbackRunRequest{RunID: runID, OperatorID: "chaos-operator", Reason: "chaos rollback"})
		if err != nil || rb.Status != "COMPENSATED" {
			_ = cc.Close()
			recovered.killAndWait()
			t.Fatalf("iteration %d: rollback failed resp=%+v err=%v", i, rb, err)
		}
		va, err := admin.VerifyAudit(opCtx, &gateway.VerifyAuditRequest{RunID: runID})
		if err != nil || !va.Valid {
			_ = cc.Close()
			recovered.killAndWait()
			t.Fatalf("iteration %d: audit verification failed resp=%+v err=%v", i, va, err)
		}
		_ = cc.Close()
		recovered.killAndWait()
	}

	mu.Lock()
	defer mu.Unlock()
	if balance != 0 {
		t.Fatalf("final balance = %d, want 0", balance)
	}
	// Strictly 2 unique mutations per iteration (1 forward + 1 compensate).
	if uniqueMutations != iterations*2 {
		t.Fatalf("uniqueMutations = %d, want %d (duplicate detected)", uniqueMutations, iterations*2)
	}
}

func TestChaosOutboxCancelUnderKill(t *testing.T) {
	bin := buildSagadBinary(t)
	agentTok := "chaos-agent-" + "fixture"
	opTok := "chaos-operator-" + "fixture"
	auditKey := "chaos-audit-signing-key-32-bytes!"

	var emailHits atomic.Int64
	stripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer stripeSrv.Close()
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		emailHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	manifestsDir := writeChaosManifests(t, stripeSrv.URL, webhookSrv.URL)
	dbPath := filepath.Join(t.TempDir(), "outbox_chaos.db")

	proc := startDaemon(t, bin, dbPath, manifestsDir, agentTok, opTok, auditKey)
	resp, err := callMCPTool(proc.agentAddr, agentTok, "run_ob_chaos", "webhook.customer_email.send", map[string]any{})
	if err != nil || resp.StatusCode != http.StatusOK {
		proc.killAndWait()
		t.Fatalf("enqueue webhook failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	proc.killAndWait()

	recovered := startDaemon(t, bin, dbPath, manifestsDir, agentTok, opTok, auditKey)
	defer recovered.killAndWait()
	cc, admin := dialAdmin(t, recovered.adminAddr)
	defer func() { _ = cc.Close() }()

	opCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+opTok))
	rb, err := admin.RollbackRun(opCtx, &gateway.RollbackRunRequest{RunID: "run_ob_chaos", OperatorID: "chaos-operator", Reason: "chaos outbox cancel"})
	if err != nil || rb.Status != "COMPENSATED" {
		t.Fatalf("rollback failed: resp=%+v err=%v", rb, err)
	}
	if emailHits.Load() != 0 {
		t.Fatalf("expected 0 webhook emails after kill+rollback, got %d", emailHits.Load())
	}
}

func TestChaosConcurrentDriftToDLQ(t *testing.T) {
	bin := buildSagadBinary(t)
	agentTok := "chaos-agent-" + "fixture"
	opTok := "chaos-operator-" + "fixture"
	auditKey := "chaos-audit-signing-key-32-bytes!"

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
	defer stripeSrv.Close()
	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	manifestsDir := writeChaosManifests(t, stripeSrv.URL, webhookSrv.URL)
	dbPath := filepath.Join(t.TempDir(), "drift_chaos.db")

	proc := startDaemon(t, bin, dbPath, manifestsDir, agentTok, opTok, auditKey)
	defer proc.killAndWait()

	resp, err := callMCPTool(proc.agentAddr, agentTok, "run_drift_chaos", "stripe.customer_balance.credit", map[string]any{
		"customer_id":  "cus_drift",
		"amount_cents": 500,
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("forward failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Concurrent out-of-band edit simulating a human operator change.
	mu.Lock()
	balance = -12345
	mu.Unlock()

	cc, admin := dialAdmin(t, proc.adminAddr)
	defer func() { _ = cc.Close() }()
	opCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+opTok))
	rb, err := admin.RollbackRun(opCtx, &gateway.RollbackRunRequest{RunID: "run_drift_chaos", OperatorID: "chaos-operator", Reason: "chaos drift check"})
	if err != nil {
		t.Fatalf("RollbackRun: %v", err)
	}
	if rb.Status != "PARTIALLY_COMPENSATED" || rb.DlqCount != 1 {
		t.Fatalf("expected PARTIALLY_COMPENSATED with dlq_count=1, got %+v", rb)
	}
	mu.Lock()
	bal := balance
	mu.Unlock()
	if bal != -12345 {
		t.Fatalf("external balance overwritten! got %d, want -12345", bal)
	}
}

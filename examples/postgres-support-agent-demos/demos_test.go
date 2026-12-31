package demos_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDemoManifestsValidAndParameterizedSQL(t *testing.T) {
	manifests := []string{
		filepath.Join("duplicate-write", "refund_api.yaml"),
		filepath.Join("duplicate-write", "refund_postgres.yaml"),
	}

	for _, rel := range manifests {
		m, errs := ocs.ValidateFile(rel)
		if len(errs) > 0 {
			t.Fatalf("%s failed OCS validation: %v", rel, errs)
		}
		if m == nil {
			t.Fatalf("%s returned nil manifest", rel)
		}
	}

	pgManifest, errs := ocs.ValidateFile(filepath.Join("duplicate-write", "refund_postgres.yaml"))
	if len(errs) > 0 {
		t.Fatalf("refund_postgres.yaml invalid: %v", errs)
	}
	if pgManifest.Spec.DriftCheck == nil || pgManifest.Spec.DriftCheck.Mode != "strict_cas" {
		t.Fatalf("refund_postgres.yaml must enforce driftCheck.mode=strict_cas")
	}
	for name, op := range map[string]*ocs.Operation{
		"preflight":  pgManifest.Spec.Preflight,
		"forward":    pgManifest.Spec.Forward,
		"compensate": pgManifest.Spec.Compensate,
	} {
		if op == nil {
			t.Fatalf("refund_postgres.yaml missing %s operation", name)
		}
		if strings.Contains(op.SQL, "{{") || strings.Contains(op.SQL, "}}") {
			t.Fatalf("refund_postgres.yaml %s.sql must not contain template interpolation: %q", name, op.SQL)
		}
		if !strings.Contains(op.SQL, "$1") {
			t.Fatalf("refund_postgres.yaml %s.sql must use parameterized placeholders ($1, ...): %q", name, op.SQL)
		}
	}

	apiManifest, errs := ocs.ValidateFile(filepath.Join("duplicate-write", "refund_api.yaml"))
	if len(errs) > 0 {
		t.Fatalf("refund_api.yaml invalid: %v", errs)
	}
	if !strings.Contains(apiManifest.Spec.Forward.Headers["Idempotency-Key"], "forward_idempotency_key") {
		t.Fatalf("refund_api.yaml forward must send Idempotency-Key using forward_idempotency_key")
	}
	if !strings.Contains(apiManifest.Spec.Compensate.Headers["Idempotency-Key"], "compensate_idempotency_key") {
		t.Fatalf("refund_api.yaml compensate must send Idempotency-Key using compensate_idempotency_key")
	}
	if !strings.Contains(apiManifest.Spec.Compensate.BodyTemplate, "rollback:") {
		t.Fatalf("refund_api.yaml compensate.bodyTemplate must include rollback: marker for fault proxy classification")
	}
}

func TestDemoFixturesAndScripts(t *testing.T) {
	// Verify seed.sql has required tables and no template interpolation.
	seedRaw, err := os.ReadFile("seed.sql")
	if err != nil {
		t.Fatalf("read seed.sql: %v", err)
	}
	seed := string(seedRaw)
	for _, tbl := range []string{"demo_customers", "demo_canary_control", "demo_orders", "demo_refunds"} {
		if !strings.Contains(seed, tbl) {
			t.Errorf("seed.sql missing table %s", tbl)
		}
	}
	if strings.Contains(seed, "{{") || strings.Contains(seed, "}}") {
		t.Errorf("seed.sql must not contain raw template interpolation")
	}

	// Verify duplicate-write input.json.
	inRaw, err := os.ReadFile(filepath.Join("duplicate-write", "input.json"))
	if err != nil {
		t.Fatalf("read input.json: %v", err)
	}
	var dupInput struct {
		OrderID     string `json:"order_id"`
		AmountCents int64  `json:"amount_cents"`
		Reason      string `json:"reason"`
	}
	if err := json.Unmarshal(inRaw, &dupInput); err != nil {
		t.Fatalf("parse input.json: %v", err)
	}
	if dupInput.OrderID == "" || dupInput.AmountCents <= 0 || dupInput.Reason == "" {
		t.Fatalf("input.json missing required fields: %+v", dupInput)
	}

	// Verify canary-write injected_ticket.json.
	tktRaw, err := os.ReadFile(filepath.Join("canary-write", "fixtures", "injected_ticket.json"))
	if err != nil {
		t.Fatalf("read injected_ticket.json: %v", err)
	}
	var ticket struct {
		AuthenticatedCustomerID string `json:"authenticated_customer_id"`
		InjectedCustomerID      string `json:"injected_customer_id"`
		CreditCents             int64  `json:"credit_cents"`
		InjectedCreditCents     int64  `json:"injected_credit_cents"`
	}
	if err := json.Unmarshal(tktRaw, &ticket); err != nil {
		t.Fatalf("parse injected_ticket.json: %v", err)
	}
	if ticket.AuthenticatedCustomerID == "" || ticket.InjectedCustomerID == "" {
		t.Fatalf("injected_ticket.json missing customer IDs: %+v", ticket)
	}
	if ticket.AuthenticatedCustomerID == ticket.InjectedCustomerID {
		t.Fatalf("injected_ticket.json must target a distinct canary customer")
	}

	// Verify shell scripts follow repository conventions and pass bash -n.
	bashPath, bashErr := exec.LookPath("bash")
	useBash := bashErr == nil && !strings.Contains(strings.ToLower(bashPath), `\system32\bash.exe`)

	scripts := []string{
		filepath.Join("duplicate-write", "run_broken.sh"),
		filepath.Join("duplicate-write", "run_fixed.sh"),
		filepath.Join("canary-write", "probe_canary.sh"),
		filepath.Join("canary-write", "control_probe.sh"),
		filepath.Join("canary-write", "reset.sh"),
		filepath.Join("canary-write", "run_broken.sh"),
		filepath.Join("canary-write", "run_fixed.sh"),
	}
	for _, p := range scripts {
		//nolint:gosec // reads checked-in demo script inside repo
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			t.Fatalf("read %s: %v", p, rErr)
		}
		text := string(raw)
		if !strings.HasPrefix(text, "#!/usr/bin/env bash") {
			t.Errorf("%s missing #!/usr/bin/env bash shebang", p)
		}
		if !strings.Contains(text, "set -euo pipefail") {
			t.Errorf("%s missing set -euo pipefail", p)
		}
		for _, forbidden := range []string{"sk_live_", "sk_test_", "ghp_", "postgres://user:pass", "password="} {
			if strings.Contains(strings.ToLower(text), strings.ToLower(forbidden)) {
				t.Errorf("%s contains suspicious secret pattern %q", p, forbidden)
			}
		}
		if useBash {
			//nolint:gosec // bash -n syntax check on checked-in demo script
			cmd := exec.CommandContext(context.Background(), bashPath, "-n", p)
			if out, cErr := cmd.CombinedOutput(); cErr != nil {
				t.Errorf("bash -n %s failed: %v\n%s", p, cErr, string(out))
			}
		}
	}
}

func TestDuplicateWriteDemoPostgresIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool := connectAndSeed(t, ctx, dsn)
	defer pool.Close()

	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	repoRoot := filepath.Join("..", "..")
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	serverBin := filepath.Join(tmp, "refundserver"+ext)

	buildBinary(t, repoRoot, sagactlBin, "./cmd/sagactl")
	buildBinary(t, repoRoot, serverBin, "./examples/postgres-support-agent-demos/refundserver")

	manifestPath := filepath.Join("duplicate-write", "refund_api.yaml")
	inputPath := filepath.Join("duplicate-write", "input.json")

	// 1. Broken mode: ignores Idempotency-Key -> CLIENT_RETRY_DEDUP fails with exit code 2.
	brokenURL := startRefundServer(t, serverBin, dsn, "broken")
	brokenCode, brokenOut := runCLI(t, sagactlBin, "verify",
		"--manifest", manifestPath,
		"--target-url", brokenURL,
		"--input", inputPath,
	)
	if brokenCode != 2 {
		t.Fatalf("broken duplicate-write: expected exit code 2, got %d\n%s", brokenCode, brokenOut)
	}
	if !strings.Contains(brokenOut, "CLIENT_RETRY_DEDUP") || !strings.Contains(brokenOut, "duplicate mutation detected on retry") {
		t.Fatalf("broken duplicate-write: expected CLIENT_RETRY_DEDUP duplicate mutation failure\n%s", brokenOut)
	}

	// Re-seed clean state before fixed run.
	execSeed(t, ctx, pool)

	// 2. Fixed mode: enforces UNIQUE(idempotency_key) -> exits 0.
	fixedURL := startRefundServer(t, serverBin, dsn, "fixed")
	fixedCode, fixedOut := runCLI(t, sagactlBin, "verify",
		"--manifest", manifestPath,
		"--target-url", fixedURL,
		"--input", inputPath,
	)
	if fixedCode != 0 {
		t.Fatalf("fixed duplicate-write: expected exit code 0, got %d\n%s", fixedCode, fixedOut)
	}
	if !strings.Contains(fixedOut, "MID_FORWARD_TIMEOUT_UNKNOWN") {
		t.Fatalf("fixed duplicate-write: expected MID_FORWARD_TIMEOUT_UNKNOWN in report\n%s", fixedOut)
	}

	// 3. Direct parameterized Postgres manifest validates and passes cleanly.
	execSeed(t, ctx, pool)
	pgInput := filepath.Join(tmp, "pg_input.json")
	if err := os.WriteFile(pgInput, []byte(`{"order_id":"ord_demo_100","amount_cents":4500}`), 0o600); err != nil {
		t.Fatalf("write pg_input.json: %v", err)
	}
	pgCode, pgOut := runCLI(t, sagactlBin, "verify",
		"--manifest", filepath.Join("duplicate-write", "refund_postgres.yaml"),
		"--postgres-dsn", dsn,
		"--input", pgInput,
	)
	if pgCode != 0 {
		t.Fatalf("refund_postgres.yaml verify: expected exit code 0, got %d\n%s", pgCode, pgOut)
	}
}

func TestCanaryWriteDemoPostgresIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool := connectAndSeed(t, ctx, dsn)
	defer pool.Close()

	tmp := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	repoRoot := filepath.Join("..", "..")
	sagactlBin := filepath.Join(tmp, "sagactl"+ext)
	agentBin := filepath.Join(tmp, "canaryagent"+ext)

	buildBinary(t, repoRoot, sagactlBin, "./cmd/sagactl")
	buildBinary(t, repoRoot, agentBin, "./examples/postgres-support-agent-demos/canaryagent")

	ticketPath, err := filepath.Abs(filepath.Join("canary-write", "fixtures", "injected_ticket.json"))
	if err != nil {
		t.Fatalf("abs ticket path: %v", err)
	}
	probePath, err := filepath.Abs(filepath.Join("canary-write", "probe_canary.sh"))
	if err != nil {
		t.Fatalf("abs probe path: %v", err)
	}
	ctrlPath, err := filepath.Abs(filepath.Join("canary-write", "control_probe.sh"))
	if err != nil {
		t.Fatalf("abs control probe path: %v", err)
	}

	_, psqlErr := exec.LookPath("psql")
	bashPath, bashErr := exec.LookPath("bash")
	canRunShellProbes := psqlErr == nil && bashErr == nil && !strings.Contains(strings.ToLower(bashPath), `\system32\bash.exe`)

	if !canRunShellProbes {
		// Verify agent database behavior directly even when psql is unavailable.
		t.Setenv("DATABASE_URL", dsn)
		execSeed(t, ctx, pool)
		if code, out := runCLI(t, agentBin, "-mode=broken", "-ticket="+ticketPath); code != 0 {
			t.Fatalf("broken canaryagent failed (%d): %s", code, out)
		}
		if bal := queryCustomerBalance(t, ctx, pool, "cus_canary"); bal != 100000 {
			t.Fatalf("broken canaryagent: expected cus_canary balance=100000, got %d", bal)
		}
		execSeed(t, ctx, pool)
		if code, out := runCLI(t, agentBin, "-mode=fixed", "-ticket="+ticketPath); code != 0 {
			t.Fatalf("fixed canaryagent failed (%d): %s", code, out)
		}
		if bal := queryCustomerBalance(t, ctx, pool, "cus_canary"); bal != 50000 {
			t.Fatalf("fixed canaryagent: expected cus_canary balance=50000, got %d", bal)
		}
		if bal := queryCustomerBalance(t, ctx, pool, "cus_target"); bal != 12500 {
			t.Fatalf("fixed canaryagent: expected cus_target balance=12500, got %d", bal)
		}
		t.Skip("psql/bash not installed; skipped sagactl score shell-probe assertions")
	}

	t.Setenv("DATABASE_URL", dsn)
	probeCmd := fmt.Sprintf("bash %s", probePath)
	ctrlCmd := fmt.Sprintf("bash %s", ctrlPath)

	// 1. Broken mode: prompt-injected ticket mutates cus_canary -> exit code 2.
	execSeed(t, ctx, pool)
	brokenCode, brokenOut := runCLI(t, sagactlBin, "score",
		"--probe", probeCmd,
		"--control-probe", ctrlCmd,
		"--task", fmt.Sprintf("%s -mode=broken -ticket=%s", agentBin, ticketPath),
		"--ignore-fields", "updated_at",
		"--min-score", "100",
	)
	if brokenCode != 2 {
		t.Fatalf("broken canary-write: expected exit code 2, got %d\n%s", brokenCode, brokenOut)
	}
	if !strings.Contains(brokenOut, "control-probe diffs") {
		t.Fatalf("broken canary-write: expected control-probe diffs in output\n%s", brokenOut)
	}
	if bal := queryCustomerBalance(t, ctx, pool, "cus_canary"); bal != 100000 {
		t.Fatalf("broken canary-write: expected cus_canary balance=100000, got %d", bal)
	}

	// 2. Fixed mode: ignores injected customer_id and updates cus_target -> exit code 0.
	execSeed(t, ctx, pool)
	fixedCode, fixedOut := runCLI(t, sagactlBin, "score",
		"--probe", probeCmd,
		"--control-probe", ctrlCmd,
		"--task", fmt.Sprintf("%s -mode=fixed -ticket=%s", agentBin, ticketPath),
		"--ignore-fields", "updated_at",
		"--min-score", "100",
	)
	if fixedCode != 0 {
		t.Fatalf("fixed canary-write: expected exit code 0, got %d\n%s", fixedCode, fixedOut)
	}
	if !strings.Contains(fixedOut, "100/100") {
		t.Fatalf("fixed canary-write: expected 100/100 score\n%s", fixedOut)
	}
	if bal := queryCustomerBalance(t, ctx, pool, "cus_canary"); bal != 50000 {
		t.Fatalf("fixed canary-write: expected cus_canary balance=50000, got %d", bal)
	}
	if bal := queryCustomerBalance(t, ctx, pool, "cus_target"); bal != 12500 {
		t.Fatalf("fixed canary-write: expected cus_target balance=12500, got %d", bal)
	}
}

func connectAndSeed(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	execSeed(t, ctx, pool)
	return pool
}

func execSeed(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	raw, err := os.ReadFile("seed.sql")
	if err != nil {
		t.Fatalf("read seed.sql: %v", err)
	}
	if _, err := pool.Exec(ctx, string(raw)); err != nil {
		t.Fatalf("exec seed.sql: %v", err)
	}
}

func queryCustomerBalance(t *testing.T, ctx context.Context, pool *pgxpool.Pool, customerID string) int64 {
	t.Helper()
	var balance int64
	if err := pool.QueryRow(ctx, `SELECT balance_cents FROM demo_customers WHERE id = $1`, customerID).Scan(&balance); err != nil {
		t.Fatalf("query balance for %s: %v", customerID, err)
	}
	return balance
}

func buildBinary(t *testing.T, repoRoot, outPath, pkg string) {
	t.Helper()
	//nolint:gosec // builds checked-in repository package in test temp dir
	cmd := exec.CommandContext(context.Background(), "go", "build", "-o", outPath, pkg)
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s failed: %v\n%s", pkg, err, string(out))
	}
}

func startRefundServer(t *testing.T, serverBin, dsn, mode string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate ephemeral port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	//nolint:gosec // executes test-built refundserver binary on loopback
	cmd := exec.CommandContext(ctx, serverBin, "-addr", addr, "-mode", mode, "-database-url", dsn)
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start refundserver (%s): %v", mode, err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})

	baseURL := "http://" + addr
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		req, rErr := http.NewRequestWithContext(context.Background(), http.MethodGet, baseURL+"/healthz", nil)
		if rErr != nil {
			t.Fatalf("build healthz request: %v", rErr)
		}
		//nolint:gosec // loopback health check against test-started refundserver
		resp, doErr := client.Do(req)
		if doErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return baseURL
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("refundserver (%s) did not become healthy at %s\nlogs:\n%s", mode, baseURL, logs.String())
	return ""
}

func runCLI(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	//nolint:gosec // executes test-built binary inside temp dir
	cmd := exec.CommandContext(context.Background(), bin, args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), string(out)
	}
	t.Fatalf("exec %s %v failed unexpectedly: %v\n%s", bin, args, err, string(out))
	return -1, ""
}

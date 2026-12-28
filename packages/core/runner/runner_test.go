package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

func TestStarterManifestsValidate(t *testing.T) {
	patterns := []string{
		filepath.Join("..", "..", "..", "compensators", "postgres", "*.yaml"),
		filepath.Join("..", "..", "..", "compensators", "stripe", "*.yaml"),
		filepath.Join("..", "..", "..", "compensators", "webhooks", "*.yaml"),
	}
	count := 0
	for _, pat := range patterns {
		files, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		for _, f := range files {
			count++
			t.Run(filepath.Base(f), func(t *testing.T) {
				if _, errs := ocs.ValidateFile(f); len(errs) > 0 {
					t.Fatalf("manifest %s failed validation: %v", f, errs)
				}
			})
		}
	}
	if count != 4 {
		t.Fatalf("expected 4 starter manifests under compensators/, found %d", count)
	}
}

func TestEnvSecretProvider(t *testing.T) {
	envName, err := runner.SecretRefToEnvVar("secret://stripe/api_key_restricted_balance")
	if err != nil {
		t.Fatalf("SecretRefToEnvVar: %v", err)
	}
	if envName != "SAGAD_SECRET_STRIPE_API_KEY_RESTRICTED_BALANCE" {
		t.Fatalf("got %q, want SAGAD_SECRET_STRIPE_API_KEY_RESTRICTED_BALANCE", envName)
	}
	t.Setenv(envName, "synthetic_test_val")
	val, err := (runner.EnvSecretProvider{}).Resolve(context.Background(), "secret://stripe/api_key_restricted_balance")
	if err != nil || val != "synthetic_test_val" {
		t.Fatalf("got (%q, %v)", val, err)
	}
	if _, err := (runner.EnvSecretProvider{}).Resolve(context.Background(), "secret://missing/key"); !errors.Is(err, runner.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
}

func TestTemplateAndDotPath(t *testing.T) {
	out, err := runner.RenderTemplate("id={{ urlquery .input.id }}&meta={{ json .input.meta }}&tag={{ printf \"%s:%d\" .tx.run_id .tx.step_seq }}", runner.TemplateContext{
		Input: map[string]any{"id": "a b", "meta": map[string]any{"k": "v"}},
		Tx:    runner.TxMeta{RunID: "r1", StepSeq: 2},
	})
	if err != nil {
		t.Fatalf("RenderTemplate: %v", err)
	}
	if !strings.Contains(out, "id=a+b") || !strings.Contains(out, "tag=r1:2") {
		t.Fatalf("unexpected render output: %q", out)
	}
	if _, err := runner.RenderTemplate("{{ .input.missing }}", runner.TemplateContext{}); err == nil {
		t.Fatal("expected missing key error")
	}
	if _, err := runner.RenderTemplate("{{ env \"PATH\" }}", runner.TemplateContext{}); err == nil {
		t.Fatal("expected disallowed func error")
	}
	val, err := runner.ExtractDotPath(map[string]any{"a": map[string]any{"b": 42}}, "$.a.b")
	if err != nil || val != 42 {
		t.Fatalf("ExtractDotPath got (%v, %v), want (42, nil)", val, err)
	}
	arrVal, err := runner.ExtractDotPath(map[string]any{
		"messages": []any{
			map[string]any{"ts": "1700000000.000100"},
		},
	}, "$.messages[0].ts")
	if err != nil || arrVal != "1700000000.000100" {
		t.Fatalf("ExtractDotPath array got (%v, %v), want ts", arrVal, err)
	}
	if _, err := runner.ExtractDotPath(map[string]any{"messages": []any{}}, "$.messages[0].ts"); err == nil {
		t.Fatal("expected out-of-bounds error for empty array")
	}
}

func TestSSRFBlockedByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := u.Port()

	r := runner.NewRunner(runner.MapSecretProvider{})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: false}))

	targets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:" + port + "/",
		"http://[::ffff:127.0.0.1]:" + port + "/",
		"http://[::ffff:169.254.169.254]/",
	}
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			m := &ocs.Manifest{
				APIVersion: ocs.APIVersion,
				Kind:       ocs.Kind,
				Metadata:   ocs.Metadata{Name: "ssrf.test", Version: "0.1.0"},
				Spec: ocs.Spec{
					Reversibility: ocs.ReversibilityReadOnly,
					Driver:        ocs.DriverHTTP,
					InputSchema:   map[string]any{"type": "object"},
					Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "GET", URL: target},
				},
			}
			_, err := r.RunForward(context.Background(), m, runner.TemplateContext{})
			if !errors.Is(err, runner.ErrSSRFBlocked) {
				t.Fatalf("target %s: got %v, want ErrSSRFBlocked", target, err)
			}
		})
	}
}

func TestRetryBehaviorAndSecretScrubbing(t *testing.T) {
	syntheticSecret := "sk_" + "test_" + "secret_12345"

	t.Run("503 twice then 200 succeeds on attempt 3", func(t *testing.T) {
		attempts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			if attempts < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		var sleeps int
		r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{"secret://test/k": syntheticSecret}})
		r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
		r.WithSleepFunc(func(context.Context, time.Duration) error {
			sleeps++
			return nil
		})
		m := &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "retry.test", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReadOnly,
				Driver:        ocs.DriverHTTP,
				CredentialRef: "secret://test/k",
				RetryPolicy:   &ocs.RetryPolicy{MaxAttempts: 4, BaseBackoffMs: 50, MaxBackoffMs: 200},
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "GET", URL: srv.URL},
			},
		}
		if _, err := r.RunForward(context.Background(), m, runner.TemplateContext{}); err != nil {
			t.Fatalf("RunForward failed: %v", err)
		}
		if attempts != 3 || sleeps != 2 {
			t.Fatalf("attempts=%d sleeps=%d, want 3 and 2", attempts, sleeps)
		}
	})

	t.Run("400 fails fast without retry and scrubs secret", func(t *testing.T) {
		attempts := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{"secret://test/k": syntheticSecret}})
		r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
		m := &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "noretry.test", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReadOnly,
				Driver:        ocs.DriverHTTP,
				CredentialRef: "secret://test/k",
				RetryPolicy:   &ocs.RetryPolicy{MaxAttempts: 4, BaseBackoffMs: 50, MaxBackoffMs: 200},
				InputSchema:   map[string]any{"type": "object"},
				Forward: &ocs.Operation{
					TimeoutMs: 2000,
					Method:    "GET",
					URL:       srv.URL + "?leak={{ .secret.value }}",
				},
			},
		}
		_, err := r.RunForward(context.Background(), m, runner.TemplateContext{})
		if !errors.Is(err, runner.ErrNonRetryable) {
			t.Fatalf("expected ErrNonRetryable, got %v", err)
		}
		if attempts != 1 {
			t.Fatalf("attempts=%d, want 1 (fail fast)", attempts)
		}
		if strings.Contains(err.Error(), syntheticSecret) {
			t.Fatalf("secret leaked in error: %v", err)
		}
	})
}

func TestStripeMockEndToEndIdempotencyAndDrift(t *testing.T) {
	var mu sync.Mutex
	balance := 0
	appliedKeys := make(map[string]map[string]any)
	txnSeq := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if req.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"balance": balance})
			return
		}
		key := req.Header.Get("Idempotency-Key")
		if cached, ok := appliedKeys[key]; ok {
			_ = json.NewEncoder(w).Encode(cached)
			return
		}
		if err := req.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		amt, _ := strconv.Atoi(req.FormValue("amount"))
		balance += amt
		txnSeq++
		resp := map[string]any{
			"id":             fmt.Sprintf("cbtxn_%d", txnSeq),
			"ending_balance": balance,
		}
		appliedKeys[key] = resp
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "stripe.customer_balance.credit", Version: "0.1.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverHTTP,
			CredentialRef: "secret://stripe/k",
			InputSchema:   map[string]any{"type": "object"},
			Preflight: &ocs.Operation{
				TimeoutMs: 2000,
				Method:    "GET",
				URL:       srv.URL + "/v1/customers/{{ .input.customer_id }}",
				Headers:   map[string]string{"Authorization": "Bearer {{ .secret.value }}"},
				Extract:   map[string]string{"prior_balance": "$.balance"},
			},
			Forward: &ocs.Operation{
				TimeoutMs:    2000,
				Method:       "POST",
				URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
				Headers:      map[string]string{"Authorization": "Bearer {{ .secret.value }}", "Idempotency-Key": "{{ .tx.forward_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"},
				BodyTemplate: "amount=-{{ .input.amount_cents }}",
				Extract:      map[string]string{"balance_txn_id": "$.id", "ending_balance": "$.ending_balance"},
			},
			Compensate: &ocs.Operation{
				TimeoutMs:    2000,
				Method:       "POST",
				URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
				Headers:      map[string]string{"Authorization": "Bearer {{ .secret.value }}", "Idempotency-Key": "{{ .tx.compensate_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"},
				BodyTemplate: "amount={{ .input.amount_cents }}",
				Extract:      map[string]string{"reversal_txn_id": "$.id", "restored_balance": "$.ending_balance"},
			},
			DriftCheck: &ocs.DriftCheck{
				Mode:       "strict_cas",
				Expression: "current.prior_balance == forward.ending_balance",
			},
		},
	}

	r := runner.NewRunner(runner.MapSecretProvider{Values: map[string]string{"secret://stripe/k": "tok_" + "mock"}})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))

	ctx := context.Background()
	tc := runner.TemplateContext{
		Input: map[string]any{"customer_id": "cus_demo", "amount_cents": 4500},
		Tx:    runner.TxMeta{RunID: "r1", StepSeq: 1, ForwardIdempotencyKey: "fwd_k1", CompensateIdempotencyKey: "cmp_k1"},
	}

	pre, err := r.RunPreflight(ctx, m, tc)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	tc.Preflight = pre.Extracted

	fwd, err := r.RunForward(ctx, m, tc)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	// Duplicate forward with same Idempotency-Key must NOT double-credit.
	if _, err := r.RunForward(ctx, m, tc); err != nil {
		t.Fatalf("duplicate forward: %v", err)
	}
	if balance != -4500 {
		t.Fatalf("balance after duplicate forward = %d, want -4500", balance)
	}
	tc.Forward = fwd.Extracted

	// Happy-path compensation restores balance to 0.
	if _, err := r.RunCompensate(ctx, m, tc); err != nil {
		t.Fatalf("compensate: %v", err)
	}
	if balance != 0 {
		t.Fatalf("balance after compensate = %d, want 0", balance)
	}

	// Drift check: mutate balance out-of-band -> compensate must return ErrDriftDetected.
	mu.Lock()
	balance = -999
	mu.Unlock()
	if _, err := r.RunCompensate(ctx, m, tc); !errors.Is(err, runner.ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected, got %v", err)
	}
}

func TestPostgresDriverCASAndDrift(t *testing.T) {
	dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SAGAD_TEST_POSTGRES_DSN not set; skipping PostgreSQL driver test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	const tbl = "sagad_runner_test_orders"
	if _, err := pool.Exec(ctx, fmt.Sprintf(`DROP TABLE IF EXISTS %s; CREATE TABLE %s (id TEXT PRIMARY KEY, status TEXT NOT NULL); INSERT INTO %s VALUES ('ord_1', 'delivered');`, tbl, tbl, tbl)); err != nil {
		t.Fatalf("setup table: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP TABLE IF EXISTS "+tbl)
	})

	m := &ocs.Manifest{
		APIVersion: ocs.APIVersion,
		Kind:       ocs.Kind,
		Metadata:   ocs.Metadata{Name: "pg.test_orders.update", Version: "0.1.0"},
		Spec: ocs.Spec{
			Reversibility: ocs.ReversibilityReversible,
			Driver:        ocs.DriverPostgres,
			InputSchema:   map[string]any{"type": "object"},
			Preflight:     &ocs.Operation{TimeoutMs: 2000, SQL: "SELECT id, status FROM " + tbl + " WHERE id = $1 FOR UPDATE", Params: []string{"{{ .input.order_id }}"}, Extract: map[string]string{"prior_status": "$.status"}},
			Forward:       &ocs.Operation{TimeoutMs: 2000, SQL: "UPDATE " + tbl + " SET status = $1 WHERE id = $2 AND status = $3 RETURNING status", Params: []string{"{{ .input.new_status }}", "{{ .input.order_id }}", "{{ .preflight.prior_status }}"}, Extract: map[string]string{"applied_status": "$.status"}},
			Compensate:    &ocs.Operation{TimeoutMs: 2000, SQL: "UPDATE " + tbl + " SET status = $1 WHERE id = $2 AND status = $3", Params: []string{"{{ .preflight.prior_status }}", "{{ .input.order_id }}", "{{ .forward.applied_status }}"}},
			DriftCheck:    &ocs.DriftCheck{Mode: "strict_cas"},
		},
	}

	r := runner.NewRunner(runner.MapSecretProvider{})
	r.RegisterDriver(ocs.DriverPostgres, runner.NewPostgresDriver(pool))
	tc := runner.TemplateContext{Input: map[string]any{"order_id": "ord_1", "new_status": "disputed"}}

	pre, err := r.RunPreflight(ctx, m, tc)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	tc.Preflight = pre.Extracted
	fwd, err := r.RunForward(ctx, m, tc)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	tc.Forward = fwd.Extracted

	// Concurrent human edit -> strict_cas must return ErrDriftDetected and preserve edit.
	if _, err := pool.Exec(ctx, "UPDATE "+tbl+" SET status = 'manual_override' WHERE id = 'ord_1'"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RunCompensate(ctx, m, tc); !errors.Is(err, runner.ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected, got %v", err)
	}
	var status string
	if err := pool.QueryRow(ctx, "SELECT status FROM "+tbl+" WHERE id = 'ord_1'").Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "manual_override" {
		t.Fatalf("status = %q, want manual_override (human edit preserved)", status)
	}
}

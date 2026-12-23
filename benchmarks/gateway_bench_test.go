package benchmarks_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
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

func setupBenchExecutor(tb testing.TB, store ledger.LedgerStore) (*gateway.Executor, *policy.Engine, func()) {
	tb.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	}))

	manifests := map[string]*ocs.Manifest{
		"bench.noop": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "bench.noop", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReadOnly,
				Driver:        ocs.DriverHTTP,
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 2000, Method: "POST", URL: srv.URL},
			},
		},
	}

	pe, err := policy.NewEngine(policy.DefaultFailClosedPolicy(), manifests)
	if err != nil {
		tb.Fatal(err)
	}
	rec, err := audit.NewChainRecorder([]byte("sagad-benchmark-signing-key-32byt"))
	if err != nil {
		tb.Fatal(err)
	}
	coord := saga.NewCoordinator(store, rec)
	r := runner.NewRunner(runner.MapSecretProvider{})
	r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
	gateSvc := gate.NewService(gate.Config{}, store, coord)
	exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)
	return exec, pe, srv.Close
}

func BenchmarkPolicyEvaluation(b *testing.B) {
	store, err := ledger.NewSQLiteStore(context.Background(), filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	_, pe, closeSrv := setupBenchExecutor(b, store)
	defer closeSrv()

	req := policy.EvalRequest{ToolName: "bench.noop", Mode: "live", Input: map[string]any{}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pe.Evaluate(req)
	}
}

func BenchmarkGatewayStepExecution(b *testing.B) {
	ctx := context.Background()
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		b.Fatal(err)
	}
	exec, _, closeSrv := setupBenchExecutor(b, store)
	defer closeSrv()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    fmt.Sprintf("bench_%d", i),
			ToolName: "bench.noop",
			Input:    map[string]any{},
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLatencyPercentilesSQLite(t *testing.T) {
	ctx := context.Background()
	store, err := ledger.NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "pct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	exec, _, closeSrv := setupBenchExecutor(t, store)
	defer closeSrv()

	reportPercentiles(t, "sqlite_wal", exec, 200)
}

func TestLatencyPercentilesPostgres(t *testing.T) {
	dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SAGAD_TEST_POSTGRES_DSN not set; skipping PostgreSQL latency percentiles")
	}
	ctx := context.Background()
	store, err := ledger.NewPostgresStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = store.MigrateDown(context.Background())
		_ = store.Close()
	}()
	_ = store.MigrateDown(ctx)
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	exec, _, closeSrv := setupBenchExecutor(t, store)
	defer closeSrv()

	reportPercentiles(t, "postgres_16", exec, 200)
}

func reportPercentiles(t *testing.T, label string, exec *gateway.Executor, n int) {
	t.Helper()
	ctx := context.Background()
	samples := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		start := time.Now()
		if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    fmt.Sprintf("pct_%s_%d", label, i),
			ToolName: "bench.noop",
			Input:    map[string]any{},
		}); err != nil {
			t.Fatal(err)
		}
		samples = append(samples, time.Since(start))
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	p50 := samples[len(samples)*50/100]
	p95 := samples[len(samples)*95/100]
	p99 := samples[len(samples)*99/100]
	t.Logf("%s (n=%d): p50=%s p95=%s p99=%s", label, n, p50, p95, p99)
}

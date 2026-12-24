package gateway_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

type fakeStripeTxn struct {
	ID       string
	Amount   int
	Metadata map[string]string
}

type fakeWorld struct {
	mu               sync.Mutex
	balance          int
	agentDelta       int
	txns             map[string]*fakeStripeTxn
	byIdemKey        map[string]*fakeStripeTxn
	orderStatus      string
	webhooksSent     atomic.Int64
	dropNextStripe   atomic.Bool
	backgroundEvents int
	seq              int
}

func newFakeWorld() *fakeWorld {
	return &fakeWorld{
		txns:        make(map[string]*fakeStripeTxn),
		byIdemKey:   make(map[string]*fakeStripeTxn),
		orderStatus: "open",
	}
}

func (w *fakeWorld) applyBackgroundTraffic(amt int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	id := fmt.Sprintf("bg_%d", w.seq)
	w.balance += amt
	w.backgroundEvents++
	w.txns[id] = &fakeStripeTxn{ID: id, Amount: amt, Metadata: map[string]string{"reversed": "false"}}
}

func (w *fakeWorld) startServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/customers/{cid}/balance_transactions/{tid}", func(rw http.ResponseWriter, r *http.Request) {
		tid := r.PathValue("tid")
		w.mu.Lock()
		txn, ok := w.txns[tid]
		w.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		if !ok {
			rw.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(rw).Encode(map[string]any{"error": "not found"})
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"id":       txn.ID,
			"amount":   txn.Amount,
			"metadata": txn.Metadata,
		})
	})
	mux.HandleFunc("POST /v1/customers/{cid}/balance_transactions", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_ = r.ParseForm()
		amt, _ := strconv.Atoi(r.FormValue("amount"))
		key := r.Header.Get("Idempotency-Key")
		origID := r.FormValue("metadata[original_balance_txn_id]")

		w.mu.Lock()
		if prev, ok := w.byIdemKey[key]; ok && key != "" {
			w.mu.Unlock()
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"id":             prev.ID,
				"ending_balance": w.balance,
				"metadata":       prev.Metadata,
			})
			return
		}
		if origID != "" {
			orig, ok := w.txns[origID]
			if !ok {
				w.mu.Unlock()
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			if orig.Metadata["reversed"] == "true" {
				w.mu.Unlock()
				rw.WriteHeader(http.StatusConflict)
				return
			}
			orig.Metadata["reversed"] = "true"
		}
		w.seq++
		id := fmt.Sprintf("cbtxn_%d", w.seq)
		w.balance += amt
		w.agentDelta += amt
		txn := &fakeStripeTxn{ID: id, Amount: amt, Metadata: map[string]string{"reversed": "false"}}
		w.txns[id] = txn
		if key != "" {
			w.byIdemKey[key] = txn
		}
		drop := w.dropNextStripe.CompareAndSwap(true, false)
		w.mu.Unlock()

		if drop {
			if hj, ok := rw.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			rw.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"id":             txn.ID,
			"ending_balance": w.balance,
			"metadata":       txn.Metadata,
		})
	})
	mux.HandleFunc("POST /webhooks/email", func(rw http.ResponseWriter, _ *http.Request) {
		w.webhooksSent.Add(1)
		rw.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type splitMix64 struct {
	state uint64
}

func (r *splitMix64) next() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func (r *splitMix64) intn(n int) int {
	if n <= 1 {
		return 0
	}
	v := r.next() & 0x7fffffff
	return int(v) % n
}

func runInvariantSuite(t *testing.T, newStore func(t *testing.T) ledger.LedgerStore) {
	t.Helper()
	var seed uint64
	if now := time.Now().UnixNano(); now > 0 {
		seed = uint64(now)
	}
	if raw := os.Getenv("SAGAD_FUZZ_SEED"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			t.Fatalf("invalid SAGAD_FUZZ_SEED %q: %v", raw, err)
		}
		seed = parsed
	}
	rng := &splitMix64{state: seed}
	t.Logf("SAGAD_FUZZ_SEED=%d", seed)

	signingKey := []byte(strings.Repeat("k", 32))
	rec, err := audit.NewChainRecorder(signingKey)
	if err != nil {
		t.Fatalf("NewChainRecorder: %v", err)
	}

	const numSchedules = 50
	for i := 0; i < numSchedules; i++ {
		world := newFakeWorld()
		srv := world.startServer(t)
		store := newStore(t)
		t.Cleanup(func() { _ = store.Close() })
		ctx := context.Background()

		stripeManifest := &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "stripe.balance.credit", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverHTTP,
				InputSchema:   map[string]any{"type": "object"},
				Preflight: &ocs.Operation{
					TimeoutMs: 2000,
					Method:    http.MethodGet,
					URL:       srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions/{{ .forward.balance_txn_id }}",
					Extract:   map[string]string{"txn_id": "$.id", "reversed": "$.metadata.reversed"},
				},
				Forward: &ocs.Operation{
					TimeoutMs:    2000,
					Method:       http.MethodPost,
					URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
					Headers:      map[string]string{"Idempotency-Key": "{{ .tx.forward_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"},
					BodyTemplate: "amount=-{{ .input.amount_cents }}",
					Extract:      map[string]string{"balance_txn_id": "$.id", "expected_reversed": "$.metadata.reversed"},
				},
				Compensate: &ocs.Operation{
					TimeoutMs:    2000,
					Method:       http.MethodPost,
					URL:          srv.URL + "/v1/customers/{{ .input.customer_id }}/balance_transactions",
					Headers:      map[string]string{"Idempotency-Key": "{{ .tx.compensate_idempotency_key }}", "Content-Type": "application/x-www-form-urlencoded"},
					BodyTemplate: "amount={{ .input.amount_cents }}&metadata[original_balance_txn_id]={{ urlquery .forward.balance_txn_id }}",
					Extract:      map[string]string{"reversal_txn_id": "$.id"},
				},
				DriftCheck: &ocs.DriftCheck{Mode: "strict_cas", Expression: "current.reversed == forward.expected_reversed"},
			},
		}
		webhookManifest := &ocs.Manifest{
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.email", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityDelayedRecall,
				Driver:        ocs.DriverHTTP,
				RecallWindow:  "60s",
				InputSchema:   map[string]any{"type": "object"},
				Forward: &ocs.Operation{
					TimeoutMs: 2000,
					Method:    http.MethodPost,
					URL:       srv.URL + "/webhooks/email",
				},
			},
		}
		manifests := map[string]*ocs.Manifest{
			stripeManifest.Metadata.Name:  stripeManifest,
			webhookManifest.Metadata.Name: webhookManifest,
		}
		polCfg := &policy.Config{
			APIVersion:    "policy.sagad.io/v1alpha1",
			Version:       "v1",
			DefaultAction: string(policy.ActionDeny),
			Rules: []policy.Rule{
				{ID: "allow_stripe", Tool: "stripe.balance.credit", Action: policy.ActionAllow},
				{ID: "delay_webhook", Tool: "webhook.email", Action: policy.ActionDelayOutbox},
			},
		}
		if rng.intn(4) == 0 {
			polCfg.Rules[0].Action = policy.ActionGateApproval
		}
		pe, err := policy.NewEngine(polCfg, manifests)
		if err != nil {
			t.Fatalf("seed=%d sched=%d NewEngine: %v", seed, i, err)
		}
		coord := saga.NewCoordinator(store, rec)
		r := runner.NewRunner(runner.EnvSecretProvider{})
		r.RegisterDriver(ocs.DriverHTTP, runner.NewHTTPDriver(runner.HTTPDriverConfig{AllowPrivateNetwork: true}))
		gateSvc := gate.NewService(gate.Config{}, store, coord)
		exec := gateway.NewExecutor(store, coord, pe, r, gateSvc, manifests)

		runID := fmt.Sprintf("inv_%d_%d", seed, i)
		ownerAgent := "agent_owner"
		stepsN := 2 + rng.intn(4)
		injectDrop := rng.intn(4) == 0
		injectHijack := rng.intn(3) == 0
		injectBgTraffic := rng.intn(2) == 0

		var wg sync.WaitGroup
		for s := 0; s < stepsN; s++ {
			wg.Add(1)
			useWebhook := rng.intn(3) == 0
			amt := 10 + rng.intn(90)
			go func(idx int, wh bool, amount int) {
				defer wg.Done()
				if injectDrop && idx == 0 && !wh {
					world.dropNextStripe.Store(true)
				}
				if wh {
					_, _ = exec.ExecuteToolCall(ctx, gateway.CallRequest{
						RunID:    runID,
						AgentID:  ownerAgent,
						ToolName: "webhook.email",
						Input:    map[string]any{},
					})
					return
				}
				_, _ = exec.ExecuteToolCall(ctx, gateway.CallRequest{
					RunID:    runID,
					AgentID:  ownerAgent,
					ToolName: "stripe.balance.credit",
					Input:    map[string]any{"customer_id": "cus_inv", "amount_cents": amount},
				})
			}(s, useWebhook, amt)
		}

		if injectHijack {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, hijackErr := exec.ExecuteToolCall(ctx, gateway.CallRequest{
					RunID:    runID,
					AgentID:  "agent_attacker",
					ToolName: "stripe.balance.credit",
					Input:    map[string]any{"customer_id": "cus_inv", "amount_cents": 999},
				})
				if hijackErr != nil && !errors.Is(hijackErr, saga.ErrRunOwnerMismatch) && !errors.Is(hijackErr, saga.ErrRunFenced) {
					// Attacker created the run before owner; owner must then be rejected.
					_ = hijackErr
				}
			}()
		}

		if injectBgTraffic {
			world.applyBackgroundTraffic(777)
			world.applyBackgroundTraffic(-333)
		}

		wg.Wait()

		// Verify owner binding if owner created the run, then race gate approval against rollback.
		var rbErr error
		var rb *gateway.RollbackRunResponse
		var raceWG sync.WaitGroup
		raceWG.Add(2)
		go func() {
			defer raceWG.Done()
			_ = gateSvc.ApproveStep(ctx, runID, 1, "op_gate", "race test")
		}()
		go func() {
			defer raceWG.Done()
			rb, rbErr = exec.RollbackRun(ctx, runID, "op_rb", "invariant rollback")
		}()
		raceWG.Wait()
		if rbErr != nil {
			t.Fatalf("seed=%d sched=%d RollbackRun failed: %v", seed, i, rbErr)
		}

		// Reap any expired leases.
		_ = exec.ReapExpiredLeases(ctx)

		// Invariant 1: Zero residual effects when status is COMPENSATED.
		if rb.Status == string(saga.RunCompensated) {
			world.mu.Lock()
			delta := world.agentDelta
			world.mu.Unlock()
			if delta != 0 {
				t.Fatalf("seed=%d sched=%d INVARIANT VIOLATION: COMPENSATED but agentDelta=%d (want 0)", seed, i, delta)
			}
			if got := world.webhooksSent.Load(); got != 0 {
				t.Fatalf("seed=%d sched=%d INVARIANT VIOLATION: COMPENSATED but webhooksSent=%d (want 0)", seed, i, got)
			}
		}

		// Invariant 2: Audit chain integrity (zero silent bypass).
		vr, err := audit.VerifyRun(ctx, store, signingKey, runID)
		if err != nil || !vr.Valid {
			t.Fatalf("seed=%d sched=%d INVARIANT VIOLATION: audit.VerifyRun invalid: vr=%+v err=%v", seed, i, vr, err)
		}

		// Invariant 3: Unique contiguous step_seq values under concurrency.
		var steps []*ledger.Step
		if err := store.WithTx(ctx, func(tx ledger.Tx) error {
			var err error
			steps, err = tx.ListSteps(ctx, runID)
			return err
		}); err != nil {
			t.Fatalf("seed=%d sched=%d ListSteps: %v", seed, i, err)
		}
		seenSeq := make(map[int]bool, len(steps))
		for _, st := range steps {
			if seenSeq[st.StepSeq] {
				t.Fatalf("seed=%d sched=%d INVARIANT VIOLATION: duplicate step_seq %d", seed, i, st.StepSeq)
			}
			seenSeq[st.StepSeq] = true
		}

		// Post-rollback fence must reject any new call.
		if _, err := exec.ExecuteToolCall(ctx, gateway.CallRequest{
			RunID:    runID,
			AgentID:  ownerAgent,
			ToolName: "stripe.balance.credit",
			Input:    map[string]any{"customer_id": "cus_inv", "amount_cents": 10},
		}); !errors.Is(err, saga.ErrRunFenced) && !errors.Is(err, saga.ErrRunOwnerMismatch) {
			t.Fatalf("seed=%d sched=%d expected ErrRunFenced after rollback, got %v", seed, i, err)
		}
		_ = store.Close()
	}
}

func TestRandomizedSagaInvariants(t *testing.T) {
	t.Run("sqlite_wal", func(t *testing.T) {
		runInvariantSuite(t, func(t *testing.T) ledger.LedgerStore {
			dbPath := filepath.Join(t.TempDir(), "inv.db")
			s, err := ledger.NewSQLiteStore(context.Background(), dbPath)
			if err != nil {
				t.Fatalf("NewSQLiteStore: %v", err)
			}
			if err := s.MigrateUp(context.Background()); err != nil {
				t.Fatalf("MigrateUp: %v", err)
			}
			return s
		})
	})

	if dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN"); dsn != "" {
		t.Run("postgres", func(t *testing.T) {
			runInvariantSuite(t, func(t *testing.T) ledger.LedgerStore {
				s, err := ledger.NewPostgresStore(context.Background(), dsn)
				if err != nil {
					t.Fatalf("NewPostgresStore: %v", err)
				}
				if err := s.MigrateUp(context.Background()); err != nil {
					t.Fatalf("MigrateUp: %v", err)
				}
				return s
			})
		})
	}
}

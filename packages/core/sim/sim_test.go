package sim_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"github.com/ArulSrivastva/Sagad/packages/core/sim"
)

func newTestStore(t *testing.T) ledger.LedgerStore {
	t.Helper()
	s, err := ledger.NewSQLiteStore(context.Background(), filepath.Join(t.TempDir(), "sim.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := s.MigrateUp(context.Background()); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func sampleManifests(strictCAS bool) map[string]*ocs.Manifest {
	driftMode := "none"
	if strictCAS {
		driftMode = "strict_cas"
	}
	return map[string]*ocs.Manifest{
		"postgres.orders.update_status": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "postgres.orders.update_status", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityReversible,
				Driver:        ocs.DriverPostgres,
				InputSchema: map[string]any{
					"type":     "object",
					"required": []any{"order_id", "new_status"},
				},
				Preflight:  &ocs.Operation{TimeoutMs: 1000, SQL: "SELECT status FROM orders WHERE id = $1"},
				Forward:    &ocs.Operation{TimeoutMs: 1000, SQL: "UPDATE orders SET status = $1 WHERE id = $2"},
				Compensate: &ocs.Operation{TimeoutMs: 1000, SQL: "UPDATE orders SET status = $1 WHERE id = $2"},
				DriftCheck: &ocs.DriftCheck{Mode: driftMode},
				Shadow: &ocs.ShadowConfig{
					ResourceKey:  "orders:{{ .input.order_id }}",
					Field:        "status",
					InitialValue: "delivered",
					ForwardValue: "{{ .input.new_status }}",
				},
			},
		},
		"webhook.email.send": {
			APIVersion: ocs.APIVersion,
			Kind:       ocs.Kind,
			Metadata:   ocs.Metadata{Name: "webhook.email.send", Version: "0.1.0"},
			Spec: ocs.Spec{
				Reversibility: ocs.ReversibilityDelayedRecall,
				Driver:        ocs.DriverHTTP,
				RecallWindow:  "30s",
				InputSchema:   map[string]any{"type": "object"},
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: "POST", URL: "https://example.invalid/email"},
				Shadow: &ocs.ShadowConfig{
					ResourceKey:  "emails:{{ .input.customer_id }}",
					Field:        "sent",
					InitialValue: false,
					ForwardValue: true,
				},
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
				Forward:       &ocs.Operation{TimeoutMs: 1000, Method: "POST", URL: "https://api.stripe.com/v1/refunds"},
				Shadow: &ocs.ShadowConfig{
					ResourceKey:  "refunds:{{ .input.charge_id }}",
					Field:        "refunded",
					InitialValue: false,
					ForwardValue: true,
				},
			},
		},
	}
}

func TestStateOverlayReadYourOwnWritesAndCAS(t *testing.T) {
	ov := sim.NewStateOverlay()
	ov.Seed("orders:ord_1", "status", "delivered")
	ov.Set("orders:ord_1", "status", "disputed")

	val, ok := ov.Get("orders:ord_1", "status")
	if !ok || val != "disputed" {
		t.Fatalf("got (%v, %v), want (disputed, true)", val, ok)
	}
	if ov.CompareAndSwap("orders:ord_1", "status", "wrong", "delivered") {
		t.Fatal("CAS must fail when expected value mismatches")
	}
	if !ov.CompareAndSwap("orders:ord_1", "status", "disputed", "delivered") {
		t.Fatal("CAS must succeed when expected value matches")
	}
	if diffs := ov.Diff(); len(diffs) != 0 {
		t.Fatalf("expected empty diff after restoring base, got %+v", diffs)
	}
}

func TestShadowEnginePlanAndRollback(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	ov := sim.NewStateOverlay()
	ov.Seed("orders:ord_4021", "status", "delivered")

	eng, err := sim.NewShadowEngine(store, sampleManifests(true), ov)
	if err != nil {
		t.Fatalf("NewShadowEngine: %v", err)
	}

	trace := []sim.TraceCall{
		{Tool: "postgres.orders.update_status", Input: map[string]any{"order_id": "ord_4021", "new_status": "disputed"}},
		{Tool: "webhook.email.send", Input: map[string]any{"customer_id": "cus_1"}},
		{Tool: "stripe.refund.create", Input: map[string]any{"charge_id": "ch_1"}},
		{Tool: "unknown.tool", Input: map[string]any{}},
	}

	rep, err := eng.RunPlan(ctx, "shadow_run_1", trace)
	if err != nil {
		t.Fatalf("RunPlan: %v", err)
	}
	if rep.Mode != "shadow" || len(rep.Steps) != 4 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.Steps[0].State != saga.StateCommitted || rep.Steps[1].State != saga.StateOutboxHeld ||
		rep.Steps[2].State != saga.StateAwaitingGate || rep.Steps[3].State != saga.StateDenied {
		t.Fatalf("unexpected states: %+v", rep.Steps)
	}
	if len(rep.OverlayDiff) != 1 || rep.OverlayDiff[0].After != "disputed" {
		t.Fatalf("unexpected overlay diff: %+v", rep.OverlayDiff)
	}

	// Verify run persisted with mode="shadow".
	if err := store.WithTx(ctx, func(tx ledger.Tx) error {
		r, err := tx.GetRun(ctx, "shadow_run_1")
		if err != nil {
			return err
		}
		if r.Mode != "shadow" {
			t.Fatalf("persisted run mode = %q, want shadow", r.Mode)
		}
		return nil
	}); err != nil {
		t.Fatalf("GetRun: %v", err)
	}

	rb, err := eng.RollbackShadowRun(ctx, "shadow_run_1")
	if err != nil {
		t.Fatalf("RollbackShadowRun: %v", err)
	}
	if rb.DLQCount != 0 {
		t.Fatalf("expected 0 DLQ entries, got %d", rb.DLQCount)
	}
	if len(ov.Diff()) != 0 {
		t.Fatalf("expected full convergence after rollback, got %+v", ov.Diff())
	}
}

func TestFuzzerAllPassAndNegativeDriftCheck(t *testing.T) {
	ctx := context.Background()
	trace := []sim.TraceCall{
		{Tool: "postgres.orders.update_status", Input: map[string]any{"order_id": "ord_4021", "new_status": "disputed"}},
		{Tool: "webhook.email.send", Input: map[string]any{"customer_id": "cus_1"}},
	}
	seed := map[string]map[string]any{
		"orders:ord_4021": {"status": "delivered"},
	}

	t.Run("all 4 scenarios pass with strict_cas", func(t *testing.T) {
		fuzzer := sim.NewFuzzer(newTestStore(t), sampleManifests(true))
		card, err := fuzzer.Run(ctx, trace, seed)
		if err != nil {
			t.Fatalf("Fuzzer.Run: %v", err)
		}
		if !card.AllPassed || card.Grade != "A" || card.RollbackConvergence != 100.0 {
			t.Fatalf("expected grade A all-pass scorecard, got:\n%s", card.FormatTable())
		}
	})

	t.Run("CONCURRENT_DRIFT_CAS fails when strict_cas disabled", func(t *testing.T) {
		fuzzer := sim.NewFuzzer(newTestStore(t), sampleManifests(false))
		card, err := fuzzer.Run(ctx, trace, seed)
		if err != nil {
			t.Fatalf("Fuzzer.Run: %v", err)
		}
		if card.AllPassed {
			t.Fatalf("expected CONCURRENT_DRIFT_CAS failure without strict_cas, got:\n%s", card.FormatTable())
		}
	})
}

package saga_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

type recordingAuditor struct {
	events []saga.TransitionEvent
	failOn saga.StepState
}

func (r *recordingAuditor) RecordTransition(_ context.Context, _ ledger.Tx, ev saga.TransitionEvent) error {
	if r.failOn != "" && ev.StateTo == r.failOn {
		return errors.New("simulated audit failure")
	}
	r.events = append(r.events, ev)
	return nil
}

type storeFactory struct {
	name string
	open func(t *testing.T) ledger.LedgerStore
}

func coordinatorBackends() []storeFactory {
	return []storeFactory{
		{
			name: "sqlite_wal",
			open: func(t *testing.T) ledger.LedgerStore {
				t.Helper()
				s, err := ledger.NewSQLiteStore(context.Background(), filepath.Join(t.TempDir(), "saga.db"))
				if err != nil {
					t.Fatalf("NewSQLiteStore: %v", err)
				}
				if err := s.MigrateUp(context.Background()); err != nil {
					t.Fatalf("MigrateUp: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			},
		},
		{
			name: "postgres_16",
			open: func(t *testing.T) ledger.LedgerStore {
				t.Helper()
				dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("SAGAD_TEST_POSTGRES_DSN not set; skipping PostgreSQL coordinator test")
				}
				s, err := ledger.NewPostgresStore(context.Background(), dsn)
				if err != nil {
					t.Fatalf("NewPostgresStore: %v", err)
				}
				_ = s.MigrateDown(context.Background())
				if err := s.MigrateUp(context.Background()); err != nil {
					t.Fatalf("MigrateUp: %v", err)
				}
				t.Cleanup(func() {
					_ = s.MigrateDown(context.Background())
					_ = s.Close()
				})
				return s
			},
		},
	}
}

func TestCoordinatorLifecycleAndRollbackPlan(t *testing.T) {
	for _, bf := range coordinatorBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := bf.open(t)
			auditor := &recordingAuditor{}
			coord := saga.NewCoordinator(store, auditor)

			if err := coord.StartRun(ctx, "run_coord", "v1alpha1", "auto_rollback"); err != nil {
				t.Fatalf("StartRun: %v", err)
			}

			// Step 1: read_only -> COMMITTED (ActionSkip)
			if _, err := coord.RegisterStep(ctx, "run_coord", 1, "pg.orders.get", "read_only", []byte(`{}`)); err != nil {
				t.Fatalf("RegisterStep 1: %v", err)
			}
			// Step 2: reversible -> COMMITTED (ActionCompensate)
			if _, err := coord.RegisterStep(ctx, "run_coord", 2, "stripe.balance.credit", "reversible", []byte(`{}`)); err != nil {
				t.Fatalf("RegisterStep 2: %v", err)
			}
			// Step 3: delayed_recall -> OUTBOX_HELD (ActionCancelOutbox)
			if _, err := coord.RegisterStep(ctx, "run_coord", 3, "webhook.email.send", "delayed_recall", []byte(`{}`)); err != nil {
				t.Fatalf("RegisterStep 3: %v", err)
			}
			// Step 4: irreversible -> COMMITTED (ActionSkipWithWarning + UNREVERSIBLE_EXPOSURE)
			if _, err := coord.RegisterStep(ctx, "run_coord", 4, "stripe.refund.create", "irreversible", []byte(`{}`)); err != nil {
				t.Fatalf("RegisterStep 4: %v", err)
			}
			// Step 5: DENIED (ignored in rollback plan)
			if _, err := coord.RegisterStep(ctx, "run_coord", 5, "unknown.tool", "reversible", []byte(`{}`)); err != nil {
				t.Fatalf("RegisterStep 5: %v", err)
			}

			for _, tr := range []struct {
				seq int
				to  saga.StepState
			}{
				{1, saga.StateExecuting},
				{1, saga.StateCommitted},
				{2, saga.StatePreSnapshot},
				{2, saga.StateExecuting},
				{2, saga.StateCommitted},
				{3, saga.StateOutboxHeld},
				{4, saga.StateAwaitingGate},
				{4, saga.StateExecuting},
				{4, saga.StateCommitted},
				{5, saga.StateDenied},
			} {
				if err := coord.TransitionStep(ctx, "run_coord", tr.seq, tr.to, []byte(`{}`)); err != nil {
					t.Fatalf("TransitionStep(%d -> %s): %v", tr.seq, tr.to, err)
				}
			}

			// Illegal transition from terminal DENIED must fail.
			if err := coord.TransitionStep(ctx, "run_coord", 5, saga.StateExecuting, nil); !errors.Is(err, saga.ErrIllegalTransition) {
				t.Fatalf("expected ErrIllegalTransition, got %v", err)
			}

			// Audit failure inside TransitionStep must roll back the state update atomically.
			auditor.failOn = saga.StateCompensating
			if err := coord.TransitionStep(ctx, "run_coord", 2, saga.StateCompensating, nil); err == nil {
				t.Fatal("expected audit failure error")
			}
			auditor.failOn = ""

			var step2 *ledger.Step
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				var err error
				step2, err = tx.GetStep(ctx, "run_coord", 2)
				return err
			}); err != nil {
				t.Fatalf("GetStep 2: %v", err)
			}
			if saga.StepState(step2.State) != saga.StateCommitted {
				t.Fatalf("step 2 state = %s, want COMMITTED after rolled-back audit failure", step2.State)
			}

			// BuildRollbackPlan must return reverse step_seq order: 4, 3, 2, 1 (5 ignored).
			plan, err := coord.BuildRollbackPlan(ctx, "run_coord")
			if err != nil {
				t.Fatalf("BuildRollbackPlan: %v", err)
			}
			if len(plan) != 4 {
				t.Fatalf("plan length = %d, want 4: %+v", len(plan), plan)
			}
			want := []struct {
				seq     int
				action  saga.RollbackActionType
				warning string
			}{
				{4, saga.ActionSkipWithWarning, saga.WarningUnreversibleExposure},
				{3, saga.ActionCancelOutbox, ""},
				{2, saga.ActionCompensate, ""},
				{1, saga.ActionSkip, ""},
			}
			for i, w := range want {
				if plan[i].StepSeq != w.seq || plan[i].Action != w.action || plan[i].Warning != w.warning {
					t.Errorf("plan[%d] = %+v, want seq=%d action=%s warning=%q", i, plan[i], w.seq, w.action, w.warning)
				}
			}
		})
	}
}

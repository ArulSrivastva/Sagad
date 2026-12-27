package ledger_test

import (
	"context"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

func TestRuntimeGuardsMigrationsAndBreakers(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := setupMigratedStore(t, bf)
			now := time.Now().UTC().Truncate(time.Microsecond)
			dl := now.Add(30 * time.Minute)

			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_guard_01",
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
				if err := tx.CreateStep(ctx, &ledger.Step{
					ID:                       "r_guard_01:1",
					RunID:                    "r_guard_01",
					StepSeq:                  1,
					ToolName:                 "order.cancel",
					Reversibility:            "reversible",
					State:                    "COMMITTED",
					ForwardIdempotencyKey:    "fwd_guard_1",
					CompensateIdempotencyKey: "cmp_guard_1",
					InputJSON:                []byte(`{"id":"1"}`),
					CreatedAt:                now,
					UpdatedAt:                now,
				}); err != nil {
					return err
				}
				if err := tx.SetStepUndoDeadline(ctx, "r_guard_01", 1, &dl, now); err != nil {
					return err
				}
				step, err := tx.GetStep(ctx, "r_guard_01", 1)
				if err != nil {
					return err
				}
				if step.UndoDeadlineAt == nil || !step.UndoDeadlineAt.Equal(dl) {
					t.Fatalf("expected undo_deadline_at %v, got %v", dl, step.UndoDeadlineAt)
				}

				if err := tx.UpsertToolBreaker(ctx, &ledger.ToolBreaker{
					ToolName:                "order.cancel",
					State:                   "OPEN_REQUIRE_APPROVAL",
					ConsecutiveUndoFailures: 3,
					Threshold:               3,
					TrippedAt:               &now,
					LastErrorRedacted:       "http 500 [REDACTED]",
					UpdatedAt:               now,
				}); err != nil {
					return err
				}
				if err := tx.RecordToolBreakerReset(ctx, &ledger.ToolBreakerAudit{
					ID:                 "audit_1",
					ToolName:           "order.cancel",
					ResetAt:            now,
					Actor:              "alice",
					Reason:             "verified fix",
					VerifiedByManifest: "order.yaml",
					Forced:             false,
				}); err != nil {
					return err
				}
				breakers, err := tx.ListToolBreakers(ctx)
				if err != nil || len(breakers) != 1 || breakers[0].State != "OPEN_REQUIRE_APPROVAL" {
					t.Fatalf("unexpected breakers: %+v err=%v", breakers, err)
				}
				audits, err := tx.ListToolBreakerAudits(ctx, "order.cancel")
				if err != nil || len(audits) != 1 || audits[0].Actor != "alice" {
					t.Fatalf("unexpected audits: %+v err=%v", audits, err)
				}
				if err := tx.UpdateRunStatus(ctx, "r_guard_01", "UNDO_WINDOW_EXPIRED", now); err != nil {
					return err
				}
				return nil
			}); err != nil {
				t.Fatalf("tx failed: %v", err)
			}
		})
	}
}

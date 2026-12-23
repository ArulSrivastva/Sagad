package ledger_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

func TestLedgerStepLeasing(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := setupMigratedStore(t, bf)
			base := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

			err := store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_lease",
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     base,
					UpdatedAt:     base,
				}); err != nil {
					return err
				}
				for seq, state := range map[int]string{1: "EXECUTING", 2: "COMPENSATING", 3: "COMMITTED"} {
					seqStr := strconv.Itoa(seq)
					if err := tx.CreateStep(ctx, &ledger.Step{
						ID:                       "s_lease_" + seqStr,
						RunID:                    "r_lease",
						StepSeq:                  seq,
						ToolName:                 "stripe.customer_balance.credit",
						Reversibility:            "reversible",
						State:                    state,
						ForwardIdempotencyKey:    "fwd_lease_" + seqStr,
						CompensateIdempotencyKey: "cmp_lease_" + seqStr,
						InputJSON:                []byte(`{}`),
						CreatedAt:                base,
						UpdatedAt:                base,
					}); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("seed failed: %v", err)
			}

			// Acquire lease on step 1.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.AcquireStepLease(ctx, "r_lease", 1, "worker_a", base, base.Add(30*time.Second))
			})
			if err != nil {
				t.Fatalf("AcquireStepLease worker_a: %v", err)
			}

			// Re-acquire by same owner succeeds (idempotent renewal).
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.AcquireStepLease(ctx, "r_lease", 1, "worker_a", base.Add(5*time.Second), base.Add(40*time.Second))
			})
			if err != nil {
				t.Fatalf("re-acquire by same owner failed: %v", err)
			}

			// Different owner while lease is active -> ErrConflict.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.AcquireStepLease(ctx, "r_lease", 1, "worker_b", base.Add(10*time.Second), base.Add(50*time.Second))
			})
			if !errors.Is(err, ledger.ErrConflict) {
				t.Fatalf("expected ErrConflict for active lease, got %v", err)
			}

			// Acquire lease on step 2 (earlier expiry) to verify ListExpiredStepLeases ordering.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.AcquireStepLease(ctx, "r_lease", 2, "worker_dead", base, base.Add(20*time.Second)); err != nil {
					return err
				}
				// Also lease step 3 (COMMITTED) with expired lease — should be filtered out by state.
				return tx.AcquireStepLease(ctx, "r_lease", 3, "worker_old", base, base.Add(10*time.Second))
			})
			if err != nil {
				t.Fatalf("seed leases 2 & 3 failed: %v", err)
			}

			// ListExpiredStepLeases at base+45s for EXECUTING, COMPENSATING -> [step 2, step 1].
			var expired []*ledger.Step
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				var err error
				expired, err = tx.ListExpiredStepLeases(ctx, []string{"EXECUTING", "COMPENSATING"}, base.Add(45*time.Second), 10)
				return err
			})
			if err != nil {
				t.Fatalf("ListExpiredStepLeases failed: %v", err)
			}
			if len(expired) != 2 || expired[0].StepSeq != 2 || expired[1].StepSeq != 1 {
				t.Fatalf("unexpected expired leases: %+v (want [seq 2, seq 1])", expired)
			}

			// Expired takeover succeeds for worker_b.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.AcquireStepLease(ctx, "r_lease", 1, "worker_b", base.Add(45*time.Second), base.Add(75*time.Second))
			})
			if err != nil {
				t.Fatalf("expired takeover failed: %v", err)
			}

			// Clear by wrong owner -> ErrConflict.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.ClearStepLease(ctx, "r_lease", 1, "worker_a", base.Add(50*time.Second))
			})
			if !errors.Is(err, ledger.ErrConflict) {
				t.Fatalf("expected ErrConflict clearing wrong owner, got %v", err)
			}

			// Clear by current owner succeeds and clears lease fields.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.ClearStepLease(ctx, "r_lease", 1, "worker_b", base.Add(50*time.Second)); err != nil {
					return err
				}
				s, err := tx.GetStep(ctx, "r_lease", 1)
				if err != nil {
					return err
				}
				if s.LeaseOwner != "" || s.LeaseExpiresAt != nil {
					t.Fatalf("expected cleared lease, got owner=%q expires=%v", s.LeaseOwner, s.LeaseExpiresAt)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("clear by owner failed: %v", err)
			}

			// Nonexistent step -> ErrNotFound.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.AcquireStepLease(ctx, "r_lease", 99, "worker_a", base, base.Add(time.Minute))
			})
			if !errors.Is(err, ledger.ErrNotFound) {
				t.Fatalf("expected ErrNotFound for missing step, got %v", err)
			}
		})
	}
}

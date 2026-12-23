package ledger_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
)

type backendFactory struct {
	name string
	open func(t *testing.T) ledger.LedgerStore
}

func testBackends() []backendFactory {
	return []backendFactory{
		{
			name: "sqlite_wal",
			open: func(t *testing.T) ledger.LedgerStore {
				t.Helper()
				dbPath := filepath.Join(t.TempDir(), "ledger.db")
				s, err := ledger.NewSQLiteStore(context.Background(), dbPath)
				if err != nil {
					t.Fatalf("NewSQLiteStore: %v", err)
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
					t.Skip("SAGAD_TEST_POSTGRES_DSN not set; skipping PostgreSQL integration test")
				}
				s, err := ledger.NewPostgresStore(context.Background(), dsn)
				if err != nil {
					t.Fatalf("NewPostgresStore: %v", err)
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

func setupMigratedStore(t *testing.T, bf backendFactory) ledger.LedgerStore {
	t.Helper()
	ctx := context.Background()
	store := bf.open(t)
	if err := store.MigrateDown(ctx); err != nil {
		t.Fatalf("initial MigrateDown: %v", err)
	}
	if err := store.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	return store
}

func TestLedgerMigrationsLifecycle(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := bf.open(t)

			if err := store.MigrateUp(ctx); err != nil {
				t.Fatalf("first MigrateUp: %v", err)
			}
			// Idempotency: running MigrateUp again must be a no-op.
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatalf("second MigrateUp (idempotent): %v", err)
			}
			if err := store.MigrateDown(ctx); err != nil {
				t.Fatalf("MigrateDown: %v", err)
			}
			// Idempotent down + re-up.
			if err := store.MigrateDown(ctx); err != nil {
				t.Fatalf("second MigrateDown: %v", err)
			}
			if err := store.MigrateUp(ctx); err != nil {
				t.Fatalf("re-MigrateUp: %v", err)
			}

			// Verify 0002_shadow_mode column default ("live"), explicit "shadow", and CHECK constraint.
			now := time.Now().UTC().Truncate(time.Microsecond)
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_mode_default",
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_mode_shadow",
					Status:        "RUNNING",
					Mode:          "shadow",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
				rDef, err := tx.GetRun(ctx, "r_mode_default")
				if err != nil {
					return err
				}
				if rDef.Mode != "live" {
					t.Fatalf("default mode = %q, want live", rDef.Mode)
				}
				rSh, err := tx.GetRun(ctx, "r_mode_shadow")
				if err != nil {
					return err
				}
				if rSh.Mode != "shadow" {
					t.Fatalf("shadow mode = %q, want shadow", rSh.Mode)
				}
				return nil
			}); err != nil {
				t.Fatalf("verify Run.Mode failed: %v", err)
			}

			err := store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_mode_bad",
					Status:        "RUNNING",
					Mode:          "invalid_mode",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				})
			})
			if !errors.Is(err, ledger.ErrConstraintViolation) {
				t.Fatalf("expected ErrConstraintViolation on invalid mode, got %v", err)
			}
		})
	}
}

func TestLedgerConstraints(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := setupMigratedStore(t, bf)
			now := time.Now().UTC().Truncate(time.Microsecond)

			// Foreign key: step referencing nonexistent run must fail.
			err := store.WithTx(ctx, func(tx ledger.Tx) error {
				return tx.CreateStep(ctx, &ledger.Step{
					ID:                       "s_fk",
					RunID:                    "missing_run",
					StepSeq:                  1,
					ToolName:                 "stripe.customer_balance.credit",
					Reversibility:            "reversible",
					State:                    "PENDING",
					ForwardIdempotencyKey:    "fwd_fk",
					CompensateIdempotencyKey: "cmp_fk",
					InputJSON:                []byte(`{}`),
					CreatedAt:                now,
					UpdatedAt:                now,
				})
			})
			if !errors.Is(err, ledger.ErrConstraintViolation) {
				t.Fatalf("expected ErrConstraintViolation on missing FK, got %v", err)
			}

			// Seed run + step + snapshot + audit event.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r1",
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
				if err := tx.CreateStep(ctx, &ledger.Step{
					ID:                       "s1",
					RunID:                    "r1",
					StepSeq:                  1,
					ToolName:                 "postgres.orders.update_status",
					Reversibility:            "reversible",
					State:                    "PENDING",
					ForwardIdempotencyKey:    "fwd_unique_1",
					CompensateIdempotencyKey: "cmp_unique_1",
					InputJSON:                []byte(`{"order_id":"ord_1"}`),
					OutputJSON:               []byte{}, // Empty slice must normalize to NULL cleanly.
					CreatedAt:                now,
					UpdatedAt:                now,
				}); err != nil {
					return err
				}
				if err := tx.SavePreSnapshot(ctx, &ledger.PreSnapshot{
					ID:          "snap1",
					RunID:       "r1",
					StepSeq:     1,
					PayloadJSON: []byte(`{"status":"delivered"}`),
					CapturedAt:  now,
				}); err != nil {
					return err
				}
				return tx.AppendAuditEvent(ctx, &ledger.AuditEvent{
					ID:          "ev1",
					RunID:       "r1",
					Seq:         1,
					StepSeq:     1,
					StateFrom:   "",
					StateTo:     "PENDING",
					PayloadJSON: []byte(`{}`),
					PrevHash:    "",
					EventHash:   "hash_1",
					CreatedAt:   now,
				})
			})
			if err != nil {
				t.Fatalf("seed tx failed: %v", err)
			}

			cases := []struct {
				name string
				fn   func(tx ledger.Tx) error
				want error
			}{
				{
					name: "duplicate step (run_id, step_seq)",
					fn: func(tx ledger.Tx) error {
						return tx.CreateStep(ctx, &ledger.Step{
							ID:                       "s_dup_seq",
							RunID:                    "r1",
							StepSeq:                  1,
							ToolName:                 "tool",
							Reversibility:            "reversible",
							State:                    "PENDING",
							ForwardIdempotencyKey:    "fwd_other",
							CompensateIdempotencyKey: "cmp_other",
							InputJSON:                []byte(`{}`),
							CreatedAt:                now,
							UpdatedAt:                now,
						})
					},
					want: ledger.ErrAlreadyExists,
				},
				{
					name: "duplicate forward_idempotency_key",
					fn: func(tx ledger.Tx) error {
						return tx.CreateStep(ctx, &ledger.Step{
							ID:                       "s_dup_fwd",
							RunID:                    "r1",
							StepSeq:                  2,
							ToolName:                 "tool",
							Reversibility:            "reversible",
							State:                    "PENDING",
							ForwardIdempotencyKey:    "fwd_unique_1",
							CompensateIdempotencyKey: "cmp_unique_2",
							InputJSON:                []byte(`{}`),
							CreatedAt:                now,
							UpdatedAt:                now,
						})
					},
					want: ledger.ErrAlreadyExists,
				},
				{
					name: "duplicate compensate_idempotency_key",
					fn: func(tx ledger.Tx) error {
						return tx.CreateStep(ctx, &ledger.Step{
							ID:                       "s_dup_cmp",
							RunID:                    "r1",
							StepSeq:                  3,
							ToolName:                 "tool",
							Reversibility:            "reversible",
							State:                    "PENDING",
							ForwardIdempotencyKey:    "fwd_unique_3",
							CompensateIdempotencyKey: "cmp_unique_1",
							InputJSON:                []byte(`{}`),
							CreatedAt:                now,
							UpdatedAt:                now,
						})
					},
					want: ledger.ErrAlreadyExists,
				},
				{
					name: "duplicate pre_snapshot (run_id, step_seq)",
					fn: func(tx ledger.Tx) error {
						return tx.SavePreSnapshot(ctx, &ledger.PreSnapshot{
							ID:          "snap_dup",
							RunID:       "r1",
							StepSeq:     1,
							PayloadJSON: []byte(`{}`),
							CapturedAt:  now,
						})
					},
					want: ledger.ErrAlreadyExists,
				},
				{
					name: "duplicate audit_event (run_id, seq)",
					fn: func(tx ledger.Tx) error {
						return tx.AppendAuditEvent(ctx, &ledger.AuditEvent{
							ID:          "ev_dup",
							RunID:       "r1",
							Seq:         1,
							StepSeq:     1,
							StateFrom:   "PENDING",
							StateTo:     "COMMITTED",
							PayloadJSON: []byte(`{}`),
							PrevHash:    "hash_1",
							EventHash:   "hash_2",
							CreatedAt:   now,
						})
					},
					want: ledger.ErrAlreadyExists,
				},
				{
					name: "invalid outbox status CHECK",
					fn: func(tx ledger.Tx) error {
						return tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
							ID:            "ob_bad",
							RunID:         "r1",
							StepSeq:       1,
							Status:        "BOGUS_STATUS",
							DispatchAfter: now,
							CreatedAt:     now,
							UpdatedAt:     now,
						})
					},
					want: ledger.ErrConstraintViolation,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					got := store.WithTx(ctx, tc.fn)
					if !errors.Is(got, tc.want) {
						t.Fatalf("got %v, want %v", got, tc.want)
					}
				})
			}
		})
	}
}

func TestLedgerTransactionalRollback(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := setupMigratedStore(t, bf)
			now := time.Now().UTC().Truncate(time.Microsecond)

			err := store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_tx",
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
				return tx.CreateStep(ctx, &ledger.Step{
					ID:                       "s_tx_1",
					RunID:                    "r_tx",
					StepSeq:                  1,
					ToolName:                 "stripe.customer_balance.credit",
					Reversibility:            "reversible",
					State:                    "PENDING",
					ForwardIdempotencyKey:    "fwd_tx_1",
					CompensateIdempotencyKey: "cmp_tx_1",
					InputJSON:                []byte(`{"amount_cents":100}`),
					CreatedAt:                now,
					UpdatedAt:                now,
				})
			})
			if err != nil {
				t.Fatalf("seed failed: %v", err)
			}

			sentinel := errors.New("simulated failure after step update and audit append")
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.UpdateStepState(ctx, "r_tx", 1, "COMMITTED", []byte(`{"id":"txn_1"}`), now.Add(time.Second)); err != nil {
					return err
				}
				if err := tx.AppendAuditEvent(ctx, &ledger.AuditEvent{
					ID:          "ev_tx_1",
					RunID:       "r_tx",
					Seq:         1,
					StepSeq:     1,
					StateFrom:   "PENDING",
					StateTo:     "COMMITTED",
					PayloadJSON: []byte(`{}`),
					PrevHash:    "",
					EventHash:   "hash_tx_1",
					CreatedAt:   now.Add(time.Second),
				}); err != nil {
					return err
				}
				return sentinel
			})
			if !errors.Is(err, sentinel) {
				t.Fatalf("expected sentinel error, got %v", err)
			}

			// Verify both writes were rolled back atomically.
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				step, err := tx.GetStep(ctx, "r_tx", 1)
				if err != nil {
					return err
				}
				if step.State != "PENDING" {
					t.Fatalf("step state = %q, want PENDING after rollback", step.State)
				}
				if len(step.OutputJSON) != 0 {
					t.Fatalf("step output_json = %q, want empty after rollback", step.OutputJSON)
				}
				events, err := tx.ListAuditEvents(ctx, "r_tx")
				if err != nil {
					return err
				}
				if len(events) != 0 {
					t.Fatalf("got %d audit events, want 0 after rollback", len(events))
				}
				return nil
			})
			if err != nil {
				t.Fatalf("verify rollback failed: %v", err)
			}
		})
	}
}

func TestLedgerOutboxClaimAndReclaimExpiredLease(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := setupMigratedStore(t, bf)
			base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
			expiredLease := base.Add(-10 * time.Second)
			activeLease := base.Add(60 * time.Second)

			err := store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_ob",
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     base,
					UpdatedAt:     base,
				}); err != nil {
					return err
				}
				// Due HELD item (sub-second timestamp precision test: 500ms vs 500000000ns).
				if err := tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
					ID:            "ob_due",
					RunID:         "r_ob",
					StepSeq:       1,
					Status:        "HELD",
					DispatchAfter: base.Add(-500 * time.Millisecond),
					CreatedAt:     base,
					UpdatedAt:     base,
				}); err != nil {
					return err
				}
				// Expired DISPATCHING item (crashed worker must be reclaimed).
				if err := tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
					ID:             "ob_expired",
					RunID:          "r_ob",
					StepSeq:        2,
					Status:         "DISPATCHING",
					DispatchAfter:  base.Add(-20 * time.Second),
					LeaseOwner:     "dead_worker",
					LeaseExpiresAt: &expiredLease,
					CreatedAt:      base,
					UpdatedAt:      base,
				}); err != nil {
					return err
				}
				// Active DISPATCHING item (must NOT be reclaimed).
				if err := tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
					ID:             "ob_active",
					RunID:          "r_ob",
					StepSeq:        3,
					Status:         "DISPATCHING",
					DispatchAfter:  base.Add(-5 * time.Second),
					LeaseOwner:     "live_worker",
					LeaseExpiresAt: &activeLease,
					CreatedAt:      base,
					UpdatedAt:      base,
				}); err != nil {
					return err
				}
				// Future HELD item (must NOT be claimed; will be cancelled).
				return tx.EnqueueOutbox(ctx, &ledger.OutboxEntry{
					ID:            "ob_future",
					RunID:         "r_ob",
					StepSeq:       4,
					Status:        "HELD",
					DispatchAfter: base.Add(30 * time.Second),
					CreatedAt:     base,
					UpdatedAt:     base,
				})
			})
			if err != nil {
				t.Fatalf("seed outbox failed: %v", err)
			}

			var claimed []*ledger.OutboxEntry
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				var err error
				claimed, err = tx.ClaimOutboxBatch(ctx, "worker_1", base, base.Add(30*time.Second), 10)
				return err
			})
			if err != nil {
				t.Fatalf("ClaimOutboxBatch failed: %v", err)
			}
			if len(claimed) != 2 {
				t.Fatalf("claimed %d entries, want 2 (ob_expired + ob_due)", len(claimed))
			}
			if claimed[0].ID != "ob_expired" || claimed[1].ID != "ob_due" {
				t.Fatalf("claimed IDs = [%s, %s], want [ob_expired, ob_due]", claimed[0].ID, claimed[1].ID)
			}
			for _, e := range claimed {
				if e.Status != "DISPATCHING" || e.LeaseOwner != "worker_1" {
					t.Fatalf("entry %s status=%s owner=%s, want DISPATCHING/worker_1", e.ID, e.Status, e.LeaseOwner)
				}
			}

			// CancelRunOutbox cancels only remaining HELD rows (ob_future).
			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.UpdateOutboxStatus(ctx, "ob_due", "DISPATCHED", base.Add(time.Second)); err != nil {
					return err
				}
				n, err := tx.CancelRunOutbox(ctx, "r_ob", base.Add(time.Second))
				if err != nil {
					return err
				}
				if n != 1 {
					t.Fatalf("CancelRunOutbox affected %d rows, want 1", n)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("outbox cancel/dispatch failed: %v", err)
			}
		})
	}
}

func TestLedgerDLQAndAuditOrdering(t *testing.T) {
	for _, bf := range testBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := setupMigratedStore(t, bf)
			now := time.Now().UTC().Truncate(time.Microsecond)

			err := store.WithTx(ctx, func(tx ledger.Tx) error {
				if err := tx.CreateRun(ctx, &ledger.Run{
					RunID:         "r_dlq",
					Status:        "PARTIALLY_COMPENSATED",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
				if err := tx.CreateDLQEntry(ctx, &ledger.DLQEntry{
					ID:                "dlq_1",
					RunID:             "r_dlq",
					StepSeq:           2,
					Reason:            "drift_detected",
					ExpectedStateJSON: []byte{}, // Empty slice -> NULL.
					ObservedStateJSON: []byte(`{"status":"manual_override"}`),
					ErrorDetail:       "strict_cas rows affected = 0",
					CreatedAt:         now,
				}); err != nil {
					return err
				}
				if err := tx.AppendAuditEvent(ctx, &ledger.AuditEvent{
					ID:          "a1",
					RunID:       "r_dlq",
					Seq:         1,
					StepSeq:     1,
					StateFrom:   "PENDING",
					StateTo:     "COMMITTED",
					PayloadJSON: []byte(`{}`),
					PrevHash:    "",
					EventHash:   "h1",
					CreatedAt:   now,
				}); err != nil {
					return err
				}
				return tx.AppendAuditEvent(ctx, &ledger.AuditEvent{
					ID:          "a2",
					RunID:       "r_dlq",
					Seq:         2,
					StepSeq:     2,
					StateFrom:   "COMPENSATING",
					StateTo:     "COMPENSATION_FAILED_DLQ",
					PayloadJSON: []byte(`{}`),
					PrevHash:    "h1",
					EventHash:   "h2",
					CreatedAt:   now.Add(time.Second),
				})
			})
			if err != nil {
				t.Fatalf("seed DLQ/audit failed: %v", err)
			}

			err = store.WithTx(ctx, func(tx ledger.Tx) error {
				unresolved, err := tx.ListDLQEntries(ctx, true)
				if err != nil {
					return err
				}
				if len(unresolved) != 1 || unresolved[0].ID != "dlq_1" {
					t.Fatalf("unresolved = %+v, want [dlq_1]", unresolved)
				}
				if err := tx.ResolveDLQEntry(ctx, "dlq_1", now.Add(time.Minute), "reconciled by on-call"); err != nil {
					return err
				}
				unresolved, err = tx.ListDLQEntries(ctx, true)
				if err != nil {
					return err
				}
				if len(unresolved) != 0 {
					t.Fatalf("expected 0 unresolved DLQ entries, got %d", len(unresolved))
				}

				latest, err := tx.GetLatestAuditEvent(ctx, "r_dlq")
				if err != nil {
					return err
				}
				if latest.Seq != 2 || latest.EventHash != "h2" {
					t.Fatalf("latest audit = seq %d hash %s, want seq 2 hash h2", latest.Seq, latest.EventHash)
				}
				all, err := tx.ListAuditEvents(ctx, "r_dlq")
				if err != nil {
					return err
				}
				if len(all) != 2 || all[0].Seq != 1 || all[1].Seq != 2 {
					t.Fatalf("ordered audit events unexpected: %+v", all)
				}
				runs, err := tx.ListRuns(ctx, 10)
				if err != nil || len(runs) == 0 {
					t.Fatalf("ListRuns failed: runs=%+v err=%v", runs, err)
				}
				gotDLQ, err := tx.GetDLQEntry(ctx, "dlq_1")
				if err != nil || gotDLQ.ID != "dlq_1" {
					t.Fatalf("GetDLQEntry failed: %+v err=%v", gotDLQ, err)
				}
				if _, err := tx.GetDLQEntry(ctx, "missing_dlq"); !errors.Is(err, ledger.ErrNotFound) {
					t.Fatalf("expected ErrNotFound for missing DLQ entry, got %v", err)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("verify DLQ/audit failed: %v", err)
			}
		})
	}
}

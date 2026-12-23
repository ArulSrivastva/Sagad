package ledger

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOnDeleteRestrictAuditAndDLQ(t *testing.T) {
	t.Run("sqlite_wal", func(t *testing.T) {
		ctx := context.Background()
		store, err := NewSQLiteStore(ctx, filepath.Join(t.TempDir(), "restrict.db"))
		if err != nil {
			t.Fatalf("NewSQLiteStore: %v", err)
		}
		defer func() { _ = store.Close() }()
		if err := store.MigrateUp(ctx); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}
		now := time.Now().UTC()

		// Seed two runs: one with an audit event, one with a DLQ entry.
		err = store.WithTx(ctx, func(tx Tx) error {
			for _, id := range []string{"r_audit", "r_dlq"} {
				if err := tx.CreateRun(ctx, &Run{
					RunID:         id,
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
			}
			if err := tx.AppendAuditEvent(ctx, &AuditEvent{
				ID:          "ev_restrict",
				RunID:       "r_audit",
				Seq:         1,
				StepSeq:     1,
				StateFrom:   "",
				StateTo:     "PENDING",
				PayloadJSON: []byte(`{}`),
				PrevHash:    "",
				EventHash:   "h_restrict",
				CreatedAt:   now,
			}); err != nil {
				return err
			}
			return tx.CreateDLQEntry(ctx, &DLQEntry{
				ID:          "dlq_restrict",
				RunID:       "r_dlq",
				StepSeq:     1,
				Reason:      "drift_detected",
				ErrorDetail: "cas conflict",
				CreatedAt:   now,
			})
		})
		if err != nil {
			t.Fatalf("seed failed: %v", err)
		}

		for _, tc := range []struct {
			name  string
			runID string
		}{
			{name: "run with audit_events cannot be deleted", runID: "r_audit"},
			{name: "run with dlq_entries cannot be deleted", runID: "r_dlq"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := store.WithTx(ctx, func(tx Tx) error {
					stx := tx.(*sqliteTx)
					_, execErr := stx.conn.ExecContext(ctx, `DELETE FROM runs WHERE run_id = ?`, tc.runID)
					return mapSQLiteError(execErr)
				})
				if !errors.Is(err, ErrConstraintViolation) {
					t.Fatalf("got %v, want ErrConstraintViolation (ON DELETE RESTRICT)", err)
				}
			})
		}
	})

	t.Run("postgres_16", func(t *testing.T) {
		dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("SAGAD_TEST_POSTGRES_DSN not set; skipping PostgreSQL ON DELETE RESTRICT test")
		}
		ctx := context.Background()
		store, err := NewPostgresStore(ctx, dsn)
		if err != nil {
			t.Fatalf("NewPostgresStore: %v", err)
		}
		defer func() {
			_ = store.MigrateDown(context.Background())
			_ = store.Close()
		}()
		if err := store.MigrateDown(ctx); err != nil {
			t.Fatalf("initial MigrateDown: %v", err)
		}
		if err := store.MigrateUp(ctx); err != nil {
			t.Fatalf("MigrateUp: %v", err)
		}
		now := time.Now().UTC()

		err = store.WithTx(ctx, func(tx Tx) error {
			for _, id := range []string{"r_pg_audit", "r_pg_dlq"} {
				if err := tx.CreateRun(ctx, &Run{
					RunID:         id,
					Status:        "RUNNING",
					PolicyVersion: "v1alpha1",
					OnFailure:     "auto_rollback",
					CreatedAt:     now,
					UpdatedAt:     now,
				}); err != nil {
					return err
				}
			}
			if err := tx.AppendAuditEvent(ctx, &AuditEvent{
				ID:          "ev_pg_restrict",
				RunID:       "r_pg_audit",
				Seq:         1,
				StepSeq:     1,
				StateFrom:   "",
				StateTo:     "PENDING",
				PayloadJSON: []byte(`{}`),
				PrevHash:    "",
				EventHash:   "h_pg_restrict",
				CreatedAt:   now,
			}); err != nil {
				return err
			}
			return tx.CreateDLQEntry(ctx, &DLQEntry{
				ID:          "dlq_pg_restrict",
				RunID:       "r_pg_dlq",
				StepSeq:     1,
				Reason:      "drift_detected",
				ErrorDetail: "cas conflict",
				CreatedAt:   now,
			})
		})
		if err != nil {
			t.Fatalf("seed failed: %v", err)
		}

		for _, tc := range []struct {
			name  string
			runID string
		}{
			{name: "run with audit_events cannot be deleted", runID: "r_pg_audit"},
			{name: "run with dlq_entries cannot be deleted", runID: "r_pg_dlq"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := store.WithTx(ctx, func(tx Tx) error {
					ptx := tx.(*postgresTx)
					_, execErr := ptx.tx.Exec(ctx, `DELETE FROM runs WHERE run_id = $1`, tc.runID)
					return mapPGError(execErr)
				})
				if !errors.Is(err, ErrConstraintViolation) {
					t.Fatalf("got %v, want ErrConstraintViolation (ON DELETE RESTRICT)", err)
				}
			})
		}
	})
}

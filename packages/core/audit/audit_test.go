package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
)

var testSigningKey = []byte("sagad-test-signing-key-32-bytes!!")

type backendFactory struct {
	name string
	open func(t *testing.T) ledger.LedgerStore
}

func auditBackends() []backendFactory {
	return []backendFactory{
		{
			name: "sqlite_wal",
			open: func(t *testing.T) ledger.LedgerStore {
				t.Helper()
				s, err := ledger.NewSQLiteStore(context.Background(), filepath.Join(t.TempDir(), "audit.db"))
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
					t.Skip("SAGAD_TEST_POSTGRES_DSN not set; skipping PostgreSQL audit chain test")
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

func TestShortKeyRejected(t *testing.T) {
	if _, err := audit.NewChainRecorder([]byte("too-short")); !errors.Is(err, audit.ErrInvalidSigningKey) {
		t.Fatalf("got %v, want ErrInvalidSigningKey", err)
	}
}

func TestRedactAndScrubSecrets(t *testing.T) {
	raw := []byte(`{"headers":{"authorization":"Bearer tok_abc.123"},"input":{"card_number":"4242","note":"leaked sk_live_XYZ123 and sk_test_ABC999 and ghp_12345678901234567890 and postgres://user:pass@db.local:5432/prod"}}`)
	redacted, err := audit.RedactPayload(raw, []string{"$.headers.Authorization", "$.input.card_number"})
	if err != nil {
		t.Fatalf("RedactPayload: %v", err)
	}
	scrubbed := string(audit.ScrubSecrets(redacted))
	for _, leak := range []string{"Bearer tok_abc", "4242", "sk_live_XYZ123", "sk_test_ABC999", "ghp_12345678901234567890", "postgres://user:pass"} {
		if strings.Contains(scrubbed, leak) {
			t.Fatalf("secret leak %q still present in: %s", leak, scrubbed)
		}
	}
}

func TestChainRecorderVerifyAndReceipt(t *testing.T) {
	for _, bf := range auditBackends() {
		t.Run(bf.name, func(t *testing.T) {
			ctx := context.Background()
			store := bf.open(t)

			recorder, err := audit.NewChainRecorder(testSigningKey)
			if err != nil {
				t.Fatalf("NewChainRecorder: %v", err)
			}
			coord := saga.NewCoordinator(store, recorder)

			if err := coord.StartRun(ctx, "run_audit", "v1alpha1", "auto_rollback"); err != nil {
				t.Fatalf("StartRun: %v", err)
			}
			if _, err := coord.RegisterStep(ctx, "run_audit", 1, "stripe.balance.credit", "reversible", []byte(`{}`)); err != nil {
				t.Fatalf("RegisterStep: %v", err)
			}
			syntheticSecret := "sk_" + "live_" + "ShouldBeScrubbed"
			payload := []byte(`{"b":2,"a":1,"secret":"` + syntheticSecret + `"}`)
			for _, st := range []saga.StepState{saga.StatePreSnapshot, saga.StateExecuting, saga.StateCommitted} {
				if err := coord.TransitionStep(ctx, "run_audit", 1, st, payload); err != nil {
					t.Fatalf("TransitionStep(%s): %v", st, err)
				}
			}

			// VerifyRun must pass with identical microsecond precision across SQLite and Postgres.
			vr, err := audit.VerifyRun(ctx, store, testSigningKey, "run_audit")
			if err != nil {
				t.Fatalf("VerifyRun: %v", err)
			}
			if !vr.Valid || vr.EventCount != 3 || vr.HeadHash == "" {
				t.Fatalf("unexpected VerifyResult: %+v", vr)
			}

			// Confirm zero secret leaks in persisted audit_events.
			if err := store.WithTx(ctx, func(tx ledger.Tx) error {
				events, err := tx.ListAuditEvents(ctx, "run_audit")
				if err != nil {
					return err
				}
				for _, ev := range events {
					if strings.Contains(string(ev.PayloadJSON), syntheticSecret) {
						t.Fatalf("secret leaked in persisted event seq %d", ev.Seq)
					}
				}
				return nil
			}); err != nil {
				t.Fatalf("inspect events: %v", err)
			}

			// Wrong signing key must fail verification.
			wrongKey := []byte("wrong-signing-key-32-bytes-long!!")
			vrWrong, err := audit.VerifyRun(ctx, store, wrongKey, "run_audit")
			if err != nil {
				t.Fatalf("VerifyRun wrong key error: %v", err)
			}
			if vrWrong.Valid || vrWrong.FirstBrokenSeq != 1 {
				t.Fatalf("expected failure at seq 1 with wrong key, got %+v", vrWrong)
			}

			// Export & verify signed receipt.
			receipt, err := audit.ExportReceipt(ctx, store, testSigningKey, "run_audit")
			if err != nil {
				t.Fatalf("ExportReceipt: %v", err)
			}
			if err := audit.VerifyReceipt(testSigningKey, receipt); err != nil {
				t.Fatalf("VerifyReceipt: %v", err)
			}

			// Tampered receipt must fail VerifyReceipt.
			tampered := *receipt
			tampered.EventCount++
			raw, _ := json.Marshal(tampered)
			var back audit.SignedReceipt
			_ = json.Unmarshal(raw, &back)
			if err := audit.VerifyReceipt(testSigningKey, &back); err == nil {
				t.Fatal("expected VerifyReceipt failure on tampered receipt")
			}
		})
	}
}

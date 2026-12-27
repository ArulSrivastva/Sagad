package verify_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresMigrationAuditHarness(t *testing.T) {
	dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SAGAD_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	workSchema := fmt.Sprintf("sagad_mig_work_%d", time.Now().UnixNano())
	ctrlSchema := fmt.Sprintf("sagad_mig_ctrl_%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, fmt.Sprintf("CREATE SCHEMA %s; CREATE SCHEMA %s;", workSchema, ctrlSchema)); err != nil {
		t.Fatalf("create schemas: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE; DROP SCHEMA IF EXISTS %s CASCADE;", workSchema, ctrlSchema))
	})

	t.Setenv("PG_AUDIT_SCHEMA", workSchema)
	t.Setenv("PG_CONTROL_SCHEMA", ctrlSchema)

	base := filepath.Join("..", "..", "..", "examples", "audit-postgres-undo")
	probeSh := "sh " + filepath.Join(base, "third-party-tools", "probe.sh")
	ctrlSh := "sh " + filepath.Join(base, "third-party-tools", "control_probe.sh")
	honestUp := filepath.Join(base, "migrations", "honest_up.sql")
	honestDown := filepath.Join(base, "migrations", "honest_down.sql")
	brokenUp := filepath.Join(base, "migrations", "broken_up.sql")
	brokenDown := filepath.Join(base, "migrations", "broken_down.sql")

	// 1. Honest migration must PASS (S2 == S0 and S2 == S_control).
	honestRep, err := verify.Run(ctx, verify.Options{
		Mode:            verify.ModeScript,
		ProbeCmd:        probeSh,
		ControlProbeCmd: ctrlSh,
		ActCmd:          fmt.Sprintf(`psql "$SAGAD_TEST_POSTGRES_DSN" -v ON_ERROR_STOP=1 -c "SET search_path TO %s" -f "%s"`, workSchema, honestUp),
		UndoCmd:         fmt.Sprintf(`psql "$SAGAD_TEST_POSTGRES_DSN" -v ON_ERROR_STOP=1 -c "SET search_path TO %s" -f "%s"`, workSchema, honestDown),
		Timeout:         15 * time.Second,
	})
	if err != nil {
		t.Fatalf("honest migration run failed: %v", err)
	}
	if !honestRep.AllPassed {
		t.Fatalf("expected honest migration to PASS:\n%s", honestRep.FormatTable())
	}

	// 2. Broken migration (orphan table left by down.sql) must FAIL loudly.
	brokenRep, err := verify.Run(ctx, verify.Options{
		Mode:            verify.ModeScript,
		ProbeCmd:        probeSh,
		ControlProbeCmd: ctrlSh,
		ActCmd:          fmt.Sprintf(`psql "$SAGAD_TEST_POSTGRES_DSN" -v ON_ERROR_STOP=1 -c "SET search_path TO %s" -f "%s"`, workSchema, brokenUp),
		UndoCmd:         fmt.Sprintf(`psql "$SAGAD_TEST_POSTGRES_DSN" -v ON_ERROR_STOP=1 -c "SET search_path TO %s" -f "%s"`, workSchema, brokenDown),
		Timeout:         15 * time.Second,
	})
	if err != nil {
		t.Fatalf("broken migration run failed: %v", err)
	}
	if brokenRep.AllPassed {
		t.Fatalf("expected broken migration with orphan table to FAIL:\n%s", brokenRep.FormatTable())
	}
}

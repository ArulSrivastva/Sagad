package writes

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgresTriggerJournalLifecycleAndEdgeCases(t *testing.T) {
	dsn := os.Getenv("SAGAD_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = os.Getenv("SAGAD_POSTGRES_DSN")
	}
	if dsn == "" {
		t.Skip("SAGAD_TEST_POSTGRES_DSN / SAGAD_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	// Fresh isolated schema for test safety.
	const schema = "sagad_writes_it"
	_, _ = pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE;")
	_ = Uninstall(ctx, pool, []string{schema})
	defer func() {
		_ = Uninstall(ctx, pool, []string{schema})
		_, _ = pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE;")
	}()

	setupSQL := `
CREATE SCHEMA sagad_writes_it;
CREATE TABLE sagad_writes_it.orders (
    id BIGSERIAL PRIMARY KEY,
    status TEXT NOT NULL,
    amount INT NOT NULL
);
CREATE TABLE sagad_writes_it.items (
    id BIGSERIAL PRIMARY KEY,
    order_id BIGINT NOT NULL REFERENCES sagad_writes_it.orders(id) ON DELETE CASCADE,
    sku TEXT NOT NULL
);
CREATE TABLE sagad_writes_it.events (
    id INT NOT NULL,
    bucket INT NOT NULL,
    PRIMARY KEY (id, bucket)
) PARTITION BY RANGE (bucket);
CREATE TABLE sagad_writes_it.events_p1 PARTITION OF sagad_writes_it.events FOR VALUES FROM (0) TO (10);
CREATE TABLE sagad_writes_it.audit_events (
    event TEXT NOT NULL,
    detail TEXT NOT NULL
);
`
	if _, err := pool.Exec(ctx, setupSQL); err != nil {
		t.Fatalf("setup schema: %v", err)
	}

	// Refuse install without disposable=true.
	if _, err := Install(ctx, pool, InstallOptions{Disposable: false, Schemas: []string{schema}}); err == nil {
		t.Fatal("expected Install to refuse when Disposable=false")
	}

	if _, err := Install(ctx, pool, InstallOptions{Disposable: true, Schemas: []string{schema}}); err != nil {
		t.Fatalf("Install: %v", err)
	}

	// 1. Insert, upsert (ON CONFLICT DO UPDATE), cascade delete, partition insert, truncate.
	if _, err := pool.Exec(ctx, `INSERT INTO sagad_writes_it.orders (id, status, amount) VALUES (1, 'open', 100)`); err != nil {
		t.Fatalf("insert order: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sagad_writes_it.orders (id, status, amount) VALUES (1, 'paid', 100) ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status`); err != nil {
		t.Fatalf("upsert order: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sagad_writes_it.items (id, order_id, sku) VALUES (10, 1, 'SKU-A')`); err != nil {
		t.Fatalf("insert item: %v", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM sagad_writes_it.orders WHERE id = 1`); err != nil {
		t.Fatalf("delete order (cascade): %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sagad_writes_it.events (id, bucket) VALUES (1, 5)`); err != nil {
		t.Fatalf("insert partition row: %v", err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE TABLE sagad_writes_it.events_p1`); err != nil {
		t.Fatalf("truncate partition: %v", err)
	}
	// PK-less table insert must be captured cleanly with PK == nil.
	if _, err := pool.Exec(ctx, `INSERT INTO sagad_writes_it.audit_events (event, detail) VALUES ('refund', 'ok')`); err != nil {
		t.Fatalf("insert pk-less audit_events: %v", err)
	}

	// 2. Rolled-back write MUST NOT appear in journal.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sagad_writes_it.orders (id, status, amount) VALUES (99, 'rolled_back', 999)`); err != nil {
		t.Fatalf("insert rolled back: %v", err)
	}
	_ = tx.Rollback(ctx)

	rows, catChanged, _, err := ReadJournal(ctx, pool, []string{schema})
	if err != nil {
		t.Fatalf("ReadJournal: %v", err)
	}
	if catChanged {
		t.Fatal("expected catalogChanged=false before DDL")
	}
	if len(rows) < 6 {
		t.Fatalf("expected >= 6 journal rows (insert, upsert update, item insert, cascade delete, order delete, partition insert, truncate), got %d: %+v", len(rows), rows)
	}
	sawTruncate := false
	for _, r := range rows {
		if r.Op == "TRUNCATE" && r.Table == "sagad_writes_it.events_p1" {
			sawTruncate = true
		}
		if r.NewRow != nil && r.NewRow["status"] == "rolled_back" {
			t.Fatal("rolled-back write leaked into journal")
		}
	}
	if !sawTruncate {
		t.Fatalf("expected TRUNCATE journal entry on events_p1, got %+v", rows)
	}

	// 3. Schema change mid-run MUST set catalogChanged=true (UNVERIFIED).
	if _, err := pool.Exec(ctx, `ALTER TABLE sagad_writes_it.orders ADD COLUMN memo TEXT`); err != nil {
		t.Fatalf("alter table: %v", err)
	}
	_, catChanged, _, err = ReadJournal(ctx, pool, []string{schema})
	if err != nil {
		t.Fatalf("ReadJournal after DDL: %v", err)
	}
	if !catChanged {
		t.Fatal("expected catalogChanged=true after ALTER TABLE")
	}
}

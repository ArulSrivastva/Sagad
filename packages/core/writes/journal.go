package writes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// JournalSchema holds the trigger journal, metadata, and trigger functions.
	JournalSchema = "sagad_writes"
	metaCatalog   = "catalog_hash"
)

const schemaDDL = `
CREATE SCHEMA IF NOT EXISTS sagad_writes;

CREATE TABLE IF NOT EXISTS sagad_writes.journal (
    seq         BIGSERIAL PRIMARY KEY,
    txid        TEXT NOT NULL DEFAULT pg_current_xact_id()::text,
    table_name  TEXT NOT NULL,
    op          TEXT NOT NULL,
    pk_json     JSONB,
    old_row     JSONB,
    new_row     JSONB,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sagad_writes.meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION sagad_writes.capture_row_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_table TEXT;
    v_pk    JSONB := '{}'::jsonb;
    v_old   JSONB;
    v_new   JSONB;
    v_rec   JSONB;
    v_col   TEXT;
BEGIN
    v_table := TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
    IF TG_OP = 'INSERT' THEN
        v_new := to_jsonb(NEW);
        v_rec := v_new;
    ELSIF TG_OP = 'UPDATE' THEN
        v_old := to_jsonb(OLD);
        v_new := to_jsonb(NEW);
        v_rec := v_new;
    ELSIF TG_OP = 'DELETE' THEN
        v_old := to_jsonb(OLD);
        v_rec := v_old;
    END IF;

    FOR v_col IN
        SELECT a.attname
          FROM pg_index i
          JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
         WHERE i.indrelid = TG_RELID AND i.indisprimary
         ORDER BY a.attnum
    LOOP
        IF v_rec ? v_col THEN
            v_pk := jsonb_set(v_pk, ARRAY[v_col], v_rec -> v_col, true);
        END IF;
    END LOOP;

    INSERT INTO sagad_writes.journal (txid, table_name, op, pk_json, old_row, new_row)
    VALUES (pg_current_xact_id()::text, v_table, TG_OP, NULLIF(v_pk, '{}'::jsonb), v_old, v_new);

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION sagad_writes.capture_truncate()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    INSERT INTO sagad_writes.journal (txid, table_name, op)
    VALUES (pg_current_xact_id()::text, TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME, 'TRUNCATE');
    RETURN NULL;
END;
$$;
`

type tableRef struct {
	schema  string
	name    string
	relkind string
}

// Install creates the sagad_writes schema, journal table, SECURITY DEFINER trigger
// functions with a fixed search_path, row triggers on every user table, and
// statement-level TRUNCATE triggers on every table and partition.
// It refuses to run unless opts.Disposable is true.
func Install(ctx context.Context, pool *pgxpool.Pool, opts InstallOptions) (string, error) {
	if pool == nil {
		return "", errors.New("writes: nil postgres pool")
	}
	if !opts.Disposable {
		return "", errors.New("writes: refusing to install triggers without explicit disposable=true flag")
	}
	if !opts.AllowUnsafeHost {
		if err := checkSafeDisposableDSN(pool.Config().ConnString()); err != nil {
			return "", err
		}
	}

	if _, err := pool.Exec(ctx, schemaDDL); err != nil {
		return "", fmt.Errorf("writes: create journal schema: %w", err)
	}

	tables, err := listUserTables(ctx, pool, opts.Schemas)
	if err != nil {
		return "", err
	}

	for _, tbl := range tables {
		fq := pgx.Identifier{tbl.schema, tbl.name}.Sanitize()
		// Use zzz_ prefix so capture runs alphabetically AFTER application AFTER triggers.
		// Separate UPDATE trigger filters out no-op updates (OLD IS NOT DISTINCT FROM NEW).
		if tbl.relkind == "r" {
			rowTrigSQL := fmt.Sprintf(
				"DROP TRIGGER IF EXISTS sagad_writes_row_trg ON %s; "+
					"DROP TRIGGER IF EXISTS zzz_sagad_capture_insdel ON %s; "+
					"DROP TRIGGER IF EXISTS zzz_sagad_capture_upd ON %s; "+
					"CREATE TRIGGER zzz_sagad_capture_insdel AFTER INSERT OR DELETE ON %s "+
					"FOR EACH ROW EXECUTE FUNCTION sagad_writes.capture_row_change(); "+
					"CREATE TRIGGER zzz_sagad_capture_upd AFTER UPDATE ON %s "+
					"FOR EACH ROW WHEN (OLD IS DISTINCT FROM NEW) EXECUTE FUNCTION sagad_writes.capture_row_change();",
				fq, fq, fq, fq, fq,
			)
			if _, err := pool.Exec(ctx, rowTrigSQL); err != nil {
				return "", fmt.Errorf("writes: install row trigger on %s: %w", fq, err)
			}
		}
		truncTrigSQL := fmt.Sprintf(
			"DROP TRIGGER IF EXISTS sagad_writes_trunc_trg ON %s; "+
				"DROP TRIGGER IF EXISTS zzz_sagad_capture_trunc ON %s; "+
				"CREATE TRIGGER zzz_sagad_capture_trunc AFTER TRUNCATE ON %s "+
				"FOR EACH STATEMENT EXECUTE FUNCTION sagad_writes.capture_truncate();",
			fq, fq, fq,
		)
		if _, err := pool.Exec(ctx, truncTrigSQL); err != nil {
			return "", fmt.Errorf("writes: install truncate trigger on %s: %w", fq, err)
		}
	}

	catHash, err := ComputeCatalogHash(ctx, pool, opts.Schemas)
	if err != nil {
		return "", err
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO sagad_writes.meta (key, value) VALUES ($1, $2)
		 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
		metaCatalog, catHash,
	); err != nil {
		return "", fmt.Errorf("writes: save catalog hash: %w", err)
	}
	return catHash, nil
}

// Uninstall drops all sagad_writes triggers from user tables and removes the schema.
func Uninstall(ctx context.Context, pool *pgxpool.Pool, schemas []string) error {
	if pool == nil {
		return errors.New("writes: nil postgres pool")
	}
	tables, err := listUserTables(ctx, pool, schemas)
	if err == nil {
		for _, tbl := range tables {
			fq := pgx.Identifier{tbl.schema, tbl.name}.Sanitize()
			_, _ = pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS sagad_writes_row_trg ON %s;", fq))
			_, _ = pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS sagad_writes_trunc_trg ON %s;", fq))
			_, _ = pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS zzz_sagad_capture_insdel ON %s;", fq))
			_, _ = pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS zzz_sagad_capture_upd ON %s;", fq))
			_, _ = pool.Exec(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS zzz_sagad_capture_trunc ON %s;", fq))
		}
	}
	if _, err := pool.Exec(ctx, "DROP SCHEMA IF EXISTS sagad_writes CASCADE;"); err != nil {
		return fmt.Errorf("writes: drop schema: %w", err)
	}
	return nil
}

// ClearJournal empties recorded rows between runs without removing triggers.
func ClearJournal(ctx context.Context, pool *pgxpool.Pool) error {
	if pool == nil {
		return errors.New("writes: nil postgres pool")
	}
	_, err := pool.Exec(ctx, "TRUNCATE TABLE sagad_writes.journal RESTART IDENTITY;")
	return err
}

// ReadJournal reads all captured rows ordered by seq and checks whether the
// user table catalog changed since Install.
func ReadJournal(ctx context.Context, pool *pgxpool.Pool, schemas []string) (rows []JournalRow, catalogChanged bool, currentHash string, err error) {
	if pool == nil {
		return nil, false, "", errors.New("writes: nil postgres pool")
	}
	currentHash, err = ComputeCatalogHash(ctx, pool, schemas)
	if err != nil {
		return nil, false, "", err
	}
	var savedHash string
	_ = pool.QueryRow(ctx, `SELECT value FROM sagad_writes.meta WHERE key = $1`, metaCatalog).Scan(&savedHash)
	if savedHash != "" && savedHash != currentHash {
		catalogChanged = true
	}

	qRows, err := pool.Query(ctx,
		`SELECT seq, txid, table_name, op, pk_json, old_row, new_row, captured_at
		   FROM sagad_writes.journal
		  ORDER BY seq ASC`)
	if err != nil {
		return nil, catalogChanged, currentHash, fmt.Errorf("writes: query journal: %w", err)
	}
	defer qRows.Close()

	for qRows.Next() {
		var jr JournalRow
		var pkRaw, oldRaw, newRaw []byte
		if scanErr := qRows.Scan(&jr.Seq, &jr.TxID, &jr.Table, &jr.Op, &pkRaw, &oldRaw, &newRaw, &jr.CapturedAt); scanErr != nil {
			return nil, catalogChanged, currentHash, fmt.Errorf("writes: scan journal row: %w", scanErr)
		}
		if len(pkRaw) > 0 {
			_ = unmarshalNumberMap(pkRaw, &jr.PK)
		}
		if len(oldRaw) > 0 {
			_ = unmarshalNumberMap(oldRaw, &jr.OldRow)
		}
		if len(newRaw) > 0 {
			_ = unmarshalNumberMap(newRaw, &jr.NewRow)
		}
		rows = append(rows, jr)
	}
	return rows, catalogChanged, currentHash, qRows.Err()
}

// ComputeCatalogHash hashes all visible user table names and column definitions
// so DDL or new tables created mid-run are detected and reported as UNVERIFIED.
func ComputeCatalogHash(ctx context.Context, pool *pgxpool.Pool, schemas []string) (string, error) {
	q := `SELECT n.nspname, c.relname, c.relkind, a.attname, format_type(a.atttypid, a.atttypmod)
	        FROM pg_class c
	        JOIN pg_namespace n ON n.oid = c.relnamespace
	        LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
	       WHERE c.relkind IN ('r', 'p')
	         AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'sagad_writes')
	         AND n.nspname NOT LIKE 'pg_toast%'`
	var args []any
	if len(schemas) > 0 {
		q += ` AND n.nspname = ANY($1)`
		args = append(args, schemas)
	}
	q += ` ORDER BY n.nspname, c.relname, a.attnum`

	rows, err := pool.Query(ctx, q, args...)
	if err != nil {
		return "", fmt.Errorf("writes: read catalog: %w", err)
	}
	defer rows.Close()

	var lines []string
	for rows.Next() {
		var ns, rel, kind string
		var col, typ *string
		if err := rows.Scan(&ns, &rel, &kind, &col, &typ); err != nil {
			return "", err
		}
		cName, cType := "", ""
		if col != nil {
			cName = *col
		}
		if typ != nil {
			cType = *typ
		}
		lines = append(lines, ns+"."+rel+":"+kind+":"+cName+":"+cType)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:]), nil
}

func listUserTables(ctx context.Context, pool *pgxpool.Pool, schemas []string) ([]tableRef, error) {
	q := `SELECT n.nspname, c.relname, c.relkind::text
	        FROM pg_class c
	        JOIN pg_namespace n ON n.oid = c.relnamespace
	       WHERE c.relkind IN ('r', 'p')
	         AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'sagad_writes')
	         AND n.nspname NOT LIKE 'pg_toast%'`
	var args []any
	if len(schemas) > 0 {
		q += ` AND n.nspname = ANY($1)`
		args = append(args, schemas)
	}
	q += ` ORDER BY n.nspname, c.relname`

	rows, err := pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("writes: list user tables: %w", err)
	}
	defer rows.Close()

	var out []tableRef
	for rows.Next() {
		var r tableRef
		if err := rows.Scan(&r.schema, &r.name, &r.relkind); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func unmarshalNumberMap(raw []byte, dst *map[string]any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	return dec.Decode(dst)
}

func checkSafeDisposableDSN(dsn string) error {
	lower := strings.ToLower(dsn)
	for _, marker := range []string{"prod.", "-prod", "_prod", "/prod", "production"} {
		if strings.Contains(lower, marker) {
			return fmt.Errorf("writes: refusing to install triggers on production-looking DSN (matched %q)", marker)
		}
	}
	return nil
}

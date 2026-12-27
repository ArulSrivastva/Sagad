package ledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // Register CGO-free SQLite driver.
)

// SQLiteStore implements LedgerStore backed by SQLite in WAL mode.
type SQLiteStore struct {
	db *sql.DB
}

// NewSQLiteStore opens a SQLite database configured for transactional integrity:
// WAL journal mode, foreign keys enabled, busy_timeout=5000ms, and MaxOpenConns(1)
// on the writer pool to prevent SQLITE_BUSY errors.
func NewSQLiteStore(ctx context.Context, path string) (*SQLiteStore, error) {
	if path == "" {
		return nil, errors.New("ledger: sqlite path must not be empty")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("ledger: open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ledger: apply %s: %w", p, err)
		}
	}
	return &SQLiteStore{db: db}, nil
}

// Close closes the underlying SQLite database pool.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// MigrateUp applies all unapplied embedded SQLite migrations idempotently.
func (s *SQLiteStore) MigrateUp(ctx context.Context) error {
	return s.WithTx(ctx, func(tx Tx) error {
		stx := tx.(*sqliteTx)
		if err := ensureSQLiteMigrationsTable(ctx, stx.conn); err != nil {
			return err
		}
		for _, m := range schemaMigrations {
			applied, err := isSQLiteMigrationApplied(ctx, stx.conn, m.version)
			if err != nil {
				return err
			}
			if applied {
				continue
			}
			raw, err := migrationsFS.ReadFile("migrations/sqlite/" + m.up)
			if err != nil {
				return fmt.Errorf("ledger: read sqlite migration %s: %w", m.up, err)
			}
			if _, err := stx.conn.ExecContext(ctx, string(raw)); err != nil {
				return fmt.Errorf("ledger: apply sqlite migration %s: %w", m.up, err)
			}
			if _, err := stx.conn.ExecContext(
				ctx,
				`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
				m.version,
				time.Now().UTC().UnixNano(),
			); err != nil {
				return fmt.Errorf("ledger: record sqlite migration %d: %w", m.version, err)
			}
		}
		return nil
	})
}

// MigrateDown reverts all applied embedded SQLite migrations in reverse order.
func (s *SQLiteStore) MigrateDown(ctx context.Context) error {
	return s.WithTx(ctx, func(tx Tx) error {
		stx := tx.(*sqliteTx)
		if err := ensureSQLiteMigrationsTable(ctx, stx.conn); err != nil {
			return err
		}
		for i := len(schemaMigrations) - 1; i >= 0; i-- {
			m := schemaMigrations[i]
			applied, err := isSQLiteMigrationApplied(ctx, stx.conn, m.version)
			if err != nil {
				return err
			}
			if !applied {
				continue
			}
			raw, err := migrationsFS.ReadFile("migrations/sqlite/" + m.down)
			if err != nil {
				return fmt.Errorf("ledger: read sqlite down migration %s: %w", m.down, err)
			}
			if _, err := stx.conn.ExecContext(ctx, string(raw)); err != nil {
				return fmt.Errorf("ledger: apply sqlite down migration %s: %w", m.down, err)
			}
			if _, err := stx.conn.ExecContext(
				ctx,
				`DELETE FROM schema_migrations WHERE version = ?`,
				m.version,
			); err != nil {
				return fmt.Errorf("ledger: remove sqlite migration record %d: %w", m.version, err)
			}
		}
		return nil
	})
}

func ensureSQLiteMigrationsTable(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		)`)
	if err != nil {
		return fmt.Errorf("ledger: ensure schema_migrations: %w", err)
	}
	return nil
}

func isSQLiteMigrationApplied(ctx context.Context, conn *sql.Conn, version int) (bool, error) {
	var v int
	err := conn.QueryRowContext(ctx, `SELECT version FROM schema_migrations WHERE version = ?`, version).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("ledger: check sqlite migration %d: %w", version, err)
	}
	return true, nil
}

// WithTx checks out a dedicated connection and executes fn inside an explicit
// BEGIN IMMEDIATE transaction so lock upgrades never fail mid-transaction with SQLITE_BUSY.
func (s *SQLiteStore) WithTx(ctx context.Context, fn func(tx Tx) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("ledger: acquire sqlite conn: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("ledger: begin immediate: %w", mapSQLiteError(err))
	}

	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK")
		}
	}()

	if err := fn(&sqliteTx{conn: conn}); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("ledger: commit sqlite tx: %w", mapSQLiteError(err))
	}
	committed = true
	return nil
}

type sqliteTx struct {
	conn *sql.Conn
}

func (t *sqliteTx) CreateRun(ctx context.Context, r *Run) error {
	mode := r.Mode
	if mode == "" {
		mode = "live"
	}
	nextSeq := r.NextStepSeq
	if nextSeq <= 0 {
		nextSeq = 1
	}
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO runs (run_id, status, mode, agent_id, next_step_seq, policy_version, on_failure, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.RunID, r.Status, mode, r.AgentID, nextSeq, r.PolicyVersion, r.OnFailure,
		r.CreatedAt.UTC().UnixNano(), r.UpdatedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) GetRun(ctx context.Context, runID string) (*Run, error) {
	var r Run
	var createdNs, updatedNs int64
	err := t.conn.QueryRowContext(
		ctx,
		`SELECT run_id, status, mode, agent_id, next_step_seq, policy_version, on_failure, created_at, updated_at
		 FROM runs WHERE run_id = ?`,
		runID,
	).Scan(&r.RunID, &r.Status, &r.Mode, &r.AgentID, &r.NextStepSeq, &r.PolicyVersion, &r.OnFailure, &createdNs, &updatedNs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	r.CreatedAt = time.Unix(0, createdNs).UTC()
	r.UpdatedAt = time.Unix(0, updatedNs).UTC()
	return &r, nil
}

func (t *sqliteTx) UpdateRunStatus(ctx context.Context, runID, status string, updatedAt time.Time) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE runs SET status = ?, updated_at = ? WHERE run_id = ?`,
		status, updatedAt.UTC().UnixNano(), runID,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	return requireRowsAffected(res)
}

func (t *sqliteTx) AllocateNextStepSeq(ctx context.Context, runID string, updatedAt time.Time) (int, error) {
	var seq int
	err := t.conn.QueryRowContext(
		ctx,
		`UPDATE runs SET next_step_seq = next_step_seq + 1, updated_at = ?
		 WHERE run_id = ?
		 RETURNING next_step_seq - 1`,
		updatedAt.UTC().UnixNano(), runID,
	).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, mapSQLiteError(err)
	}
	return seq, nil
}

func (t *sqliteTx) ListRuns(ctx context.Context, limit int) ([]*Run, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := t.conn.QueryContext(
		ctx,
		`SELECT run_id, status, mode, agent_id, next_step_seq, policy_version, on_failure, created_at, updated_at
		 FROM runs ORDER BY created_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Run
	for rows.Next() {
		var r Run
		var createdNs, updatedNs int64
		if err := rows.Scan(&r.RunID, &r.Status, &r.Mode, &r.AgentID, &r.NextStepSeq, &r.PolicyVersion, &r.OnFailure, &createdNs, &updatedNs); err != nil {
			return nil, mapSQLiteError(err)
		}
		r.CreatedAt = time.Unix(0, createdNs).UTC()
		r.UpdatedAt = time.Unix(0, updatedNs).UTC()
		out = append(out, &r)
	}
	return out, mapSQLiteError(rows.Err())
}

func (t *sqliteTx) CreateStep(ctx context.Context, s *Step) error {
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO steps (
			id, run_id, step_seq, tool_name, reversibility, state,
			forward_idempotency_key, compensate_idempotency_key, client_call_key,
			input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
			undo_deadline_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		s.ID, s.RunID, s.StepSeq, s.ToolName, s.Reversibility, s.State,
		s.ForwardIdempotencyKey, s.CompensateIdempotencyKey, nullableString(s.ClientCallKey),
		string(s.InputJSON), nullableJSONString(s.OutputJSON),
		nullableString(s.LeaseOwner), nullableUnixNano(s.LeaseExpiresAt), nullableUnixNano(s.GateExpiresAt),
		nullableUnixNano(s.UndoDeadlineAt), s.CreatedAt.UTC().UnixNano(), s.UpdatedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) GetStep(ctx context.Context, runID string, stepSeq int) (*Step, error) {
	row := t.conn.QueryRowContext(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps WHERE run_id = ? AND step_seq = ?`,
		runID, stepSeq,
	)
	return scanSQLiteStep(row)
}

func (t *sqliteTx) GetStepByClientCallKey(ctx context.Context, runID, clientCallKey string) (*Step, error) {
	row := t.conn.QueryRowContext(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps WHERE run_id = ? AND client_call_key = ?`,
		runID, clientCallKey,
	)
	return scanSQLiteStep(row)
}

func (t *sqliteTx) ListSteps(ctx context.Context, runID string) ([]*Step, error) {
	rows, err := t.conn.QueryContext(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps WHERE run_id = ? ORDER BY step_seq ASC`,
		runID,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Step
	for rows.Next() {
		s, err := scanSQLiteStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, mapSQLiteError(rows.Err())
}

func (t *sqliteTx) SetStepGateExpiry(ctx context.Context, runID string, stepSeq int, expiresAt *time.Time, updatedAt time.Time) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE steps SET gate_expires_at = ?, updated_at = ?
		 WHERE run_id = ? AND step_seq = ?`,
		nullableUnixNano(expiresAt), updatedAt.UTC().UnixNano(), runID, stepSeq,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	return requireRowsAffected(res)
}

func (t *sqliteTx) SetStepUndoDeadline(ctx context.Context, runID string, stepSeq int, deadline *time.Time, updatedAt time.Time) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE steps SET undo_deadline_at = ?, updated_at = ?
		 WHERE run_id = ? AND step_seq = ?`,
		nullableUnixNano(deadline), updatedAt.UTC().UnixNano(), runID, stepSeq,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	return requireRowsAffected(res)
}

func (t *sqliteTx) ListExpiredGateSteps(ctx context.Context, now time.Time, limit int) ([]*Step, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := t.conn.QueryContext(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps
		 WHERE state = 'AWAITING_GATE'
		   AND gate_expires_at IS NOT NULL
		   AND gate_expires_at <= ?
		 ORDER BY gate_expires_at ASC
		 LIMIT ?`,
		now.UTC().UnixNano(), limit,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Step
	for rows.Next() {
		s, err := scanSQLiteStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, mapSQLiteError(rows.Err())
}

func (t *sqliteTx) UpdateStepState(ctx context.Context, runID string, stepSeq int, state string, outputJSON []byte, updatedAt time.Time) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE steps SET state = ?, output_json = ?, updated_at = ?
		 WHERE run_id = ? AND step_seq = ?`,
		state, nullableJSONString(outputJSON), updatedAt.UTC().UnixNano(), runID, stepSeq,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	return requireRowsAffected(res)
}

func (t *sqliteTx) AcquireStepLease(ctx context.Context, runID string, stepSeq int, owner string, now, leaseUntil time.Time) error {
	nowNs := now.UTC().UnixNano()
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE steps
		 SET lease_owner = ?, lease_expires_at = ?, updated_at = ?
		 WHERE run_id = ? AND step_seq = ?
		   AND (lease_owner IS NULL OR lease_owner = ? OR lease_expires_at <= ?)`,
		owner, leaseUntil.UTC().UnixNano(), nowNs, runID, stepSeq, owner, nowNs,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := t.GetStep(ctx, runID, stepSeq); err != nil {
		return err
	}
	return fmt.Errorf("%w: step %s:%d is leased by another owner", ErrConflict, runID, stepSeq)
}

func (t *sqliteTx) ClearStepLease(ctx context.Context, runID string, stepSeq int, owner string, updatedAt time.Time) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE steps
		 SET lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
		 WHERE run_id = ? AND step_seq = ? AND lease_owner = ?`,
		updatedAt.UTC().UnixNano(), runID, stepSeq, owner,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	if _, err := t.GetStep(ctx, runID, stepSeq); err != nil {
		return err
	}
	return fmt.Errorf("%w: step %s:%d is not leased by %q", ErrConflict, runID, stepSeq, owner)
}

func (t *sqliteTx) ListExpiredStepLeases(ctx context.Context, states []string, now time.Time, limit int) ([]*Step, error) {
	if len(states) == 0 || limit <= 0 {
		return nil, nil
	}
	placeholders := make([]string, len(states))
	args := make([]any, 0, len(states)+2)
	for i, s := range states {
		placeholders[i] = "?"
		args = append(args, s)
	}
	args = append(args, now.UTC().UnixNano(), limit)

	// #nosec G201 -- placeholders contains only static "?" tokens; all values are bound as parameters.
	query := fmt.Sprintf(
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps
		 WHERE state IN (%s)
		   AND lease_expires_at IS NOT NULL
		   AND lease_expires_at <= ?
		 ORDER BY lease_expires_at ASC
		 LIMIT ?`,
		strings.Join(placeholders, ","),
	)
	rows, err := t.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Step
	for rows.Next() {
		s, err := scanSQLiteStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, mapSQLiteError(rows.Err())
}

func (t *sqliteTx) SavePreSnapshot(ctx context.Context, snap *PreSnapshot) error {
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO pre_snapshots (id, run_id, step_seq, payload_json, captured_at)
		 VALUES (?, ?, ?, ?, ?)`,
		snap.ID, snap.RunID, snap.StepSeq, string(snap.PayloadJSON), snap.CapturedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) GetPreSnapshot(ctx context.Context, runID string, stepSeq int) (*PreSnapshot, error) {
	var snap PreSnapshot
	var payload string
	var capturedNs int64
	err := t.conn.QueryRowContext(
		ctx,
		`SELECT id, run_id, step_seq, payload_json, captured_at
		 FROM pre_snapshots WHERE run_id = ? AND step_seq = ?`,
		runID, stepSeq,
	).Scan(&snap.ID, &snap.RunID, &snap.StepSeq, &payload, &capturedNs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	snap.PayloadJSON = []byte(payload)
	snap.CapturedAt = time.Unix(0, capturedNs).UTC()
	return &snap, nil
}

func (t *sqliteTx) EnqueueOutbox(ctx context.Context, entry *OutboxEntry) error {
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO outbox_queue (
			id, run_id, step_seq, status, dispatch_after,
			lease_owner, lease_expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.RunID, entry.StepSeq, entry.Status,
		entry.DispatchAfter.UTC().UnixNano(),
		nullableString(entry.LeaseOwner), nullableUnixNano(entry.LeaseExpiresAt),
		entry.CreatedAt.UTC().UnixNano(), entry.UpdatedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) GetOutboxByStep(ctx context.Context, runID string, stepSeq int) (*OutboxEntry, error) {
	row := t.conn.QueryRowContext(
		ctx,
		`SELECT id, run_id, step_seq, status, dispatch_after,
		        lease_owner, lease_expires_at, created_at, updated_at
		 FROM outbox_queue WHERE run_id = ? AND step_seq = ? ORDER BY created_at DESC LIMIT 1`,
		runID, stepSeq,
	)
	e, err := scanSQLiteOutbox(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return e, err
}

func (t *sqliteTx) GetDLQEntry(ctx context.Context, id string) (*DLQEntry, error) {
	var e DLQEntry
	var expected, observed, note sql.NullString
	var resolvedNs sql.NullInt64
	var createdNs int64
	err := t.conn.QueryRowContext(
		ctx,
		`SELECT id, run_id, step_seq, reason, expected_state_json,
		        observed_state_json, error_detail, resolved_at, resolution_note, created_at
		 FROM dlq_entries WHERE id = ?`,
		id,
	).Scan(&e.ID, &e.RunID, &e.StepSeq, &e.Reason, &expected, &observed, &e.ErrorDetail, &resolvedNs, &note, &createdNs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	if expected.Valid {
		e.ExpectedStateJSON = []byte(expected.String)
	}
	if observed.Valid {
		e.ObservedStateJSON = []byte(observed.String)
	}
	if resolvedNs.Valid {
		ts := time.Unix(0, resolvedNs.Int64).UTC()
		e.ResolvedAt = &ts
	}
	if note.Valid {
		e.ResolutionNote = note.String
	}
	e.CreatedAt = time.Unix(0, createdNs).UTC()
	return &e, nil
}

func (t *sqliteTx) ClaimOutboxBatch(ctx context.Context, workerID string, now, leaseUntil time.Time, limit int) ([]*OutboxEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	nowNs := now.UTC().UnixNano()
	leaseNs := leaseUntil.UTC().UnixNano()

	rows, err := t.conn.QueryContext(
		ctx,
		`SELECT id, run_id, step_seq, status, dispatch_after,
		        lease_owner, lease_expires_at, created_at, updated_at
		 FROM outbox_queue
		 WHERE (status = 'HELD' AND dispatch_after <= ?)
		    OR (status = 'DISPATCHING' AND lease_expires_at <= ?)
		 ORDER BY dispatch_after ASC
		 LIMIT ?`,
		nowNs, nowNs, limit,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()

	var claimed []*OutboxEntry
	for rows.Next() {
		e, err := scanSQLiteOutbox(rows)
		if err != nil {
			return nil, err
		}
		claimed = append(claimed, e)
	}
	if err := rows.Err(); err != nil {
		return nil, mapSQLiteError(err)
	}
	if err := rows.Close(); err != nil {
		return nil, mapSQLiteError(err)
	}

	leaseCopy := leaseUntil.UTC()
	for _, e := range claimed {
		if _, err := t.conn.ExecContext(
			ctx,
			`UPDATE outbox_queue
			 SET status = 'DISPATCHING', lease_owner = ?, lease_expires_at = ?, updated_at = ?
			 WHERE id = ?`,
			workerID, leaseNs, nowNs, e.ID,
		); err != nil {
			return nil, mapSQLiteError(err)
		}
		e.Status = "DISPATCHING"
		e.LeaseOwner = workerID
		e.LeaseExpiresAt = &leaseCopy
		e.UpdatedAt = now.UTC()
	}
	return claimed, nil
}

func (t *sqliteTx) UpdateOutboxStatus(ctx context.Context, id, status string, updatedAt time.Time) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE outbox_queue SET status = ?, updated_at = ? WHERE id = ?`,
		status, updatedAt.UTC().UnixNano(), id,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	return requireRowsAffected(res)
}

func (t *sqliteTx) CancelRunOutbox(ctx context.Context, runID string, updatedAt time.Time) (int64, error) {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE outbox_queue SET status = 'CANCELLED', updated_at = ?
		 WHERE run_id = ? AND status = 'HELD'`,
		updatedAt.UTC().UnixNano(), runID,
	)
	if err != nil {
		return 0, mapSQLiteError(err)
	}
	return res.RowsAffected()
}

func (t *sqliteTx) CreateDLQEntry(ctx context.Context, entry *DLQEntry) error {
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO dlq_entries (
			id, run_id, step_seq, reason, expected_state_json,
			observed_state_json, error_detail, resolved_at, resolution_note, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.RunID, entry.StepSeq, entry.Reason,
		nullableJSONString(entry.ExpectedStateJSON), nullableJSONString(entry.ObservedStateJSON),
		entry.ErrorDetail, nullableUnixNano(entry.ResolvedAt),
		nullableString(entry.ResolutionNote), entry.CreatedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) ListDLQEntries(ctx context.Context, unresolvedOnly bool) ([]*DLQEntry, error) {
	query := `SELECT id, run_id, step_seq, reason, expected_state_json,
	                 observed_state_json, error_detail, resolved_at, resolution_note, created_at
	          FROM dlq_entries`
	if unresolvedOnly {
		query += ` WHERE resolved_at IS NULL`
	}
	query += ` ORDER BY created_at ASC`

	rows, err := t.conn.QueryContext(ctx, query)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()

	var out []*DLQEntry
	for rows.Next() {
		var e DLQEntry
		var expected, observed, note sql.NullString
		var resolvedNs sql.NullInt64
		var createdNs int64
		if err := rows.Scan(
			&e.ID, &e.RunID, &e.StepSeq, &e.Reason,
			&expected, &observed, &e.ErrorDetail,
			&resolvedNs, &note, &createdNs,
		); err != nil {
			return nil, mapSQLiteError(err)
		}
		if expected.Valid {
			e.ExpectedStateJSON = []byte(expected.String)
		}
		if observed.Valid {
			e.ObservedStateJSON = []byte(observed.String)
		}
		if resolvedNs.Valid {
			ts := time.Unix(0, resolvedNs.Int64).UTC()
			e.ResolvedAt = &ts
		}
		if note.Valid {
			e.ResolutionNote = note.String
		}
		e.CreatedAt = time.Unix(0, createdNs).UTC()
		out = append(out, &e)
	}
	return out, mapSQLiteError(rows.Err())
}

func (t *sqliteTx) ResolveDLQEntry(ctx context.Context, id string, resolvedAt time.Time, note string) error {
	res, err := t.conn.ExecContext(
		ctx,
		`UPDATE dlq_entries SET resolved_at = ?, resolution_note = ? WHERE id = ?`,
		resolvedAt.UTC().UnixNano(), note, id,
	)
	if err != nil {
		return mapSQLiteError(err)
	}
	return requireRowsAffected(res)
}

func (t *sqliteTx) AppendAuditEvent(ctx context.Context, ev *AuditEvent) error {
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO audit_events (
			id, run_id, seq, step_seq, state_from, state_to,
			payload_json, prev_hash, event_hash, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.RunID, ev.Seq, ev.StepSeq, ev.StateFrom, ev.StateTo,
		string(ev.PayloadJSON), ev.PrevHash, ev.EventHash, ev.CreatedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) GetLatestAuditEvent(ctx context.Context, runID string) (*AuditEvent, error) {
	row := t.conn.QueryRowContext(
		ctx,
		`SELECT id, run_id, seq, step_seq, state_from, state_to,
		        payload_json, prev_hash, event_hash, created_at
		 FROM audit_events WHERE run_id = ? ORDER BY seq DESC LIMIT 1`,
		runID,
	)
	return scanSQLiteAudit(row)
}

func (t *sqliteTx) ListAuditEvents(ctx context.Context, runID string) ([]*AuditEvent, error) {
	rows, err := t.conn.QueryContext(
		ctx,
		`SELECT id, run_id, seq, step_seq, state_from, state_to,
		        payload_json, prev_hash, event_hash, created_at
		 FROM audit_events WHERE run_id = ? ORDER BY seq ASC`,
		runID,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()

	var out []*AuditEvent
	for rows.Next() {
		ev, err := scanSQLiteAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, mapSQLiteError(rows.Err())
}

type scanner interface {
	Scan(dest ...any) error
}

func (t *sqliteTx) GetToolBreaker(ctx context.Context, toolName string) (*ToolBreaker, error) {
	row := t.conn.QueryRowContext(
		ctx,
		`SELECT tool_name, state, consecutive_undo_failures, threshold, tripped_at, last_error_redacted, updated_at
		 FROM tool_circuit_breakers WHERE tool_name = ?`,
		toolName,
	)
	return scanSQLiteBreaker(row)
}

func (t *sqliteTx) UpsertToolBreaker(ctx context.Context, b *ToolBreaker) error {
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO tool_circuit_breakers (
			tool_name, state, consecutive_undo_failures, threshold, tripped_at, last_error_redacted, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(tool_name) DO UPDATE SET
			state = excluded.state,
			consecutive_undo_failures = excluded.consecutive_undo_failures,
			threshold = excluded.threshold,
			tripped_at = excluded.tripped_at,
			last_error_redacted = excluded.last_error_redacted,
			updated_at = excluded.updated_at`,
		b.ToolName, b.State, b.ConsecutiveUndoFailures, b.Threshold,
		nullableUnixNano(b.TrippedAt), b.LastErrorRedacted, b.UpdatedAt.UTC().UnixNano(),
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) ListToolBreakers(ctx context.Context) ([]*ToolBreaker, error) {
	rows, err := t.conn.QueryContext(
		ctx,
		`SELECT tool_name, state, consecutive_undo_failures, threshold, tripped_at, last_error_redacted, updated_at
		 FROM tool_circuit_breakers ORDER BY tool_name ASC`,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()
	var out []*ToolBreaker
	for rows.Next() {
		b, scanErr := scanSQLiteBreaker(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, b)
	}
	return out, mapSQLiteError(rows.Err())
}

func (t *sqliteTx) RecordToolBreakerReset(ctx context.Context, entry *ToolBreakerAudit) error {
	forcedInt := 0
	if entry.Forced {
		forcedInt = 1
	}
	_, err := t.conn.ExecContext(
		ctx,
		`INSERT INTO tool_breaker_audit (
			id, tool_name, reset_at, actor, reason, verified_by_manifest, forced
		) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.ToolName, entry.ResetAt.UTC().UnixNano(),
		entry.Actor, entry.Reason, entry.VerifiedByManifest, forcedInt,
	)
	return mapSQLiteError(err)
}

func (t *sqliteTx) ListToolBreakerAudits(ctx context.Context, toolName string) ([]*ToolBreakerAudit, error) {
	query := `SELECT id, tool_name, reset_at, actor, reason, verified_by_manifest, forced FROM tool_breaker_audit`
	var args []any
	if toolName != "" {
		query += ` WHERE tool_name = ?`
		args = append(args, toolName)
	}
	query += ` ORDER BY reset_at DESC`
	rows, err := t.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	defer func() { _ = rows.Close() }()
	var out []*ToolBreakerAudit
	for rows.Next() {
		var a ToolBreakerAudit
		var resetNs int64
		var forcedInt int
		if err := rows.Scan(&a.ID, &a.ToolName, &resetNs, &a.Actor, &a.Reason, &a.VerifiedByManifest, &forcedInt); err != nil {
			return nil, mapSQLiteError(err)
		}
		a.ResetAt = time.Unix(0, resetNs).UTC()
		a.Forced = forcedInt != 0
		out = append(out, &a)
	}
	return out, mapSQLiteError(rows.Err())
}

func scanSQLiteBreaker(row scanner) (*ToolBreaker, error) {
	var b ToolBreaker
	var trippedNs sql.NullInt64
	var updatedNs int64
	err := row.Scan(
		&b.ToolName, &b.State, &b.ConsecutiveUndoFailures, &b.Threshold,
		&trippedNs, &b.LastErrorRedacted, &updatedNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	if trippedNs.Valid {
		ts := time.Unix(0, trippedNs.Int64).UTC()
		b.TrippedAt = &ts
	}
	b.UpdatedAt = time.Unix(0, updatedNs).UTC()
	return &b, nil
}

func scanSQLiteStep(row scanner) (*Step, error) {
	var s Step
	var input string
	var output, leaseOwner, clientCallKey sql.NullString
	var leaseNs, gateNs, undoDeadlineNs sql.NullInt64
	var createdNs, updatedNs int64
	err := row.Scan(
		&s.ID, &s.RunID, &s.StepSeq, &s.ToolName, &s.Reversibility, &s.State,
		&s.ForwardIdempotencyKey, &s.CompensateIdempotencyKey, &clientCallKey,
		&input, &output, &leaseOwner, &leaseNs, &gateNs, &undoDeadlineNs, &createdNs, &updatedNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	if clientCallKey.Valid {
		s.ClientCallKey = clientCallKey.String
	}
	s.InputJSON = []byte(input)
	if output.Valid {
		s.OutputJSON = []byte(output.String)
	}
	if leaseOwner.Valid {
		s.LeaseOwner = leaseOwner.String
	}
	if leaseNs.Valid {
		ts := time.Unix(0, leaseNs.Int64).UTC()
		s.LeaseExpiresAt = &ts
	}
	if gateNs.Valid {
		ts := time.Unix(0, gateNs.Int64).UTC()
		s.GateExpiresAt = &ts
	}
	if undoDeadlineNs.Valid {
		ts := time.Unix(0, undoDeadlineNs.Int64).UTC()
		s.UndoDeadlineAt = &ts
	}
	s.CreatedAt = time.Unix(0, createdNs).UTC()
	s.UpdatedAt = time.Unix(0, updatedNs).UTC()
	return &s, nil
}

func scanSQLiteOutbox(row scanner) (*OutboxEntry, error) {
	var e OutboxEntry
	var leaseOwner sql.NullString
	var dispatchNs, createdNs, updatedNs int64
	var leaseNs sql.NullInt64
	err := row.Scan(
		&e.ID, &e.RunID, &e.StepSeq, &e.Status, &dispatchNs,
		&leaseOwner, &leaseNs, &createdNs, &updatedNs,
	)
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	e.DispatchAfter = time.Unix(0, dispatchNs).UTC()
	if leaseOwner.Valid {
		e.LeaseOwner = leaseOwner.String
	}
	if leaseNs.Valid {
		ts := time.Unix(0, leaseNs.Int64).UTC()
		e.LeaseExpiresAt = &ts
	}
	e.CreatedAt = time.Unix(0, createdNs).UTC()
	e.UpdatedAt = time.Unix(0, updatedNs).UTC()
	return &e, nil
}

func scanSQLiteAudit(row scanner) (*AuditEvent, error) {
	var ev AuditEvent
	var payload string
	var createdNs int64
	err := row.Scan(
		&ev.ID, &ev.RunID, &ev.Seq, &ev.StepSeq, &ev.StateFrom, &ev.StateTo,
		&payload, &ev.PrevHash, &ev.EventHash, &createdNs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapSQLiteError(err)
	}
	ev.PayloadJSON = []byte(payload)
	ev.CreatedAt = time.Unix(0, createdNs).UTC()
	return &ev, nil
}

func nullableJSONString(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

func requireRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func mapSQLiteError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "PRIMARY KEY constraint failed") {
		return fmt.Errorf("%w: %v", ErrAlreadyExists, err)
	}
	if strings.Contains(msg, "FOREIGN KEY constraint failed") || strings.Contains(msg, "CHECK constraint failed") {
		return fmt.Errorf("%w: %v", ErrConstraintViolation, err)
	}
	if strings.Contains(msg, "SQLITE_BUSY") {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	return err
}

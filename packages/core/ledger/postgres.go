package ledger

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements LedgerStore backed by PostgreSQL 16+ via pgxpool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore connects to PostgreSQL using the provided DSN.
func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	if dsn == "" {
		return nil, errors.New("ledger: postgres dsn must not be empty")
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("ledger: connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ledger: ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// Close closes the underlying PostgreSQL connection pool.
func (s *PostgresStore) Close() error {
	s.pool.Close()
	return nil
}

// MigrateUp applies all unapplied embedded PostgreSQL migrations idempotently.
func (s *PostgresStore) MigrateUp(ctx context.Context) error {
	return s.WithTx(ctx, func(tx Tx) error {
		ptx := tx.(*postgresTx)
		if err := ensurePGMigrationsTable(ctx, ptx.tx); err != nil {
			return err
		}
		for _, m := range schemaMigrations {
			applied, err := isPGMigrationApplied(ctx, ptx.tx, m.version)
			if err != nil {
				return err
			}
			if applied {
				continue
			}
			raw, err := migrationsFS.ReadFile("migrations/postgres/" + m.up)
			if err != nil {
				return fmt.Errorf("ledger: read postgres migration %s: %w", m.up, err)
			}
			if _, err := ptx.tx.Exec(ctx, string(raw)); err != nil {
				return fmt.Errorf("ledger: apply postgres migration %s: %w", m.up, mapPGError(err))
			}
			if _, err := ptx.tx.Exec(
				ctx,
				`INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`,
				m.version,
				time.Now().UTC(),
			); err != nil {
				return fmt.Errorf("ledger: record postgres migration %d: %w", m.version, mapPGError(err))
			}
		}
		return nil
	})
}

// MigrateDown reverts all applied embedded PostgreSQL migrations in reverse order.
func (s *PostgresStore) MigrateDown(ctx context.Context) error {
	return s.WithTx(ctx, func(tx Tx) error {
		ptx := tx.(*postgresTx)
		if err := ensurePGMigrationsTable(ctx, ptx.tx); err != nil {
			return err
		}
		for i := len(schemaMigrations) - 1; i >= 0; i-- {
			m := schemaMigrations[i]
			applied, err := isPGMigrationApplied(ctx, ptx.tx, m.version)
			if err != nil {
				return err
			}
			if !applied {
				continue
			}
			raw, err := migrationsFS.ReadFile("migrations/postgres/" + m.down)
			if err != nil {
				return fmt.Errorf("ledger: read postgres down migration %s: %w", m.down, err)
			}
			if _, err := ptx.tx.Exec(ctx, string(raw)); err != nil {
				return fmt.Errorf("ledger: apply postgres down migration %s: %w", m.down, mapPGError(err))
			}
			if _, err := ptx.tx.Exec(
				ctx,
				`DELETE FROM schema_migrations WHERE version = $1`,
				m.version,
			); err != nil {
				return fmt.Errorf("ledger: remove postgres migration record %d: %w", m.version, mapPGError(err))
			}
		}
		return nil
	})
}

func ensurePGMigrationsTable(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version    INTEGER PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL
		)`)
	if err != nil {
		return fmt.Errorf("ledger: ensure schema_migrations: %w", mapPGError(err))
	}
	return nil
}

func isPGMigrationApplied(ctx context.Context, tx pgx.Tx, version int) (bool, error) {
	var v int
	err := tx.QueryRow(ctx, `SELECT version FROM schema_migrations WHERE version = $1`, version).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("ledger: check postgres migration %d: %w", version, mapPGError(err))
	}
	return true, nil
}

// WithTx executes fn inside a SERIALIZABLE PostgreSQL transaction, retrying
// up to 5 times with short bounded backoff on SQLSTATE 40001 serialization failures.
func (s *PostgresStore) WithTx(ctx context.Context, fn func(tx Tx) error) error {
	const maxAttempts = 5
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := time.Duration(10*(1<<(attempt-1))) * time.Millisecond
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		err := s.withTxOnce(ctx, fn)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrSerializationFailure) {
			return err
		}
		lastErr = err
	}
	return lastErr
}

func (s *PostgresStore) withTxOnce(ctx context.Context, fn func(tx Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return mapPGError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.WithoutCancel(ctx))
		}
	}()

	if err := fn(&postgresTx{tx: tx}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return mapPGError(err)
	}
	committed = true
	return nil
}

type postgresTx struct {
	tx pgx.Tx
}

func (t *postgresTx) CreateRun(ctx context.Context, r *Run) error {
	mode := r.Mode
	if mode == "" {
		mode = "live"
	}
	nextSeq := r.NextStepSeq
	if nextSeq <= 0 {
		nextSeq = 1
	}
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO runs (run_id, status, mode, agent_id, next_step_seq, policy_version, on_failure, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		r.RunID, r.Status, mode, r.AgentID, nextSeq, r.PolicyVersion, r.OnFailure, r.CreatedAt.UTC(), r.UpdatedAt.UTC(),
	)
	return mapPGError(err)
}

func (t *postgresTx) GetRun(ctx context.Context, runID string) (*Run, error) {
	var r Run
	err := t.tx.QueryRow(
		ctx,
		`SELECT run_id, status, mode, agent_id, next_step_seq, policy_version, on_failure, created_at, updated_at
		 FROM runs WHERE run_id = $1`,
		runID,
	).Scan(&r.RunID, &r.Status, &r.Mode, &r.AgentID, &r.NextStepSeq, &r.PolicyVersion, &r.OnFailure, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	r.CreatedAt = r.CreatedAt.UTC()
	r.UpdatedAt = r.UpdatedAt.UTC()
	return &r, nil
}

func (t *postgresTx) UpdateRunStatus(ctx context.Context, runID, status string, updatedAt time.Time) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE runs SET status = $1, updated_at = $2 WHERE run_id = $3`,
		status, updatedAt.UTC(), runID,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *postgresTx) AllocateNextStepSeq(ctx context.Context, runID string, updatedAt time.Time) (int, error) {
	var seq int
	err := t.tx.QueryRow(
		ctx,
		`UPDATE runs SET next_step_seq = next_step_seq + 1, updated_at = $1
		 WHERE run_id = $2
		 RETURNING next_step_seq - 1`,
		updatedAt.UTC(), runID,
	).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, mapPGError(err)
	}
	return seq, nil
}

func (t *postgresTx) ListRuns(ctx context.Context, limit int) ([]*Run, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := t.tx.Query(
		ctx,
		`SELECT run_id, status, mode, agent_id, next_step_seq, policy_version, on_failure, created_at, updated_at
		 FROM runs ORDER BY created_at DESC LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()
	var out []*Run
	for rows.Next() {
		var r Run
		if err := rows.Scan(&r.RunID, &r.Status, &r.Mode, &r.AgentID, &r.NextStepSeq, &r.PolicyVersion, &r.OnFailure, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, mapPGError(err)
		}
		r.CreatedAt = r.CreatedAt.UTC()
		r.UpdatedAt = r.UpdatedAt.UTC()
		out = append(out, &r)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) CreateStep(ctx context.Context, s *Step) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO steps (
			id, run_id, step_seq, tool_name, reversibility, state,
			forward_idempotency_key, compensate_idempotency_key, client_call_key,
			input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
			undo_deadline_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		s.ID, s.RunID, s.StepSeq, s.ToolName, s.Reversibility, s.State,
		s.ForwardIdempotencyKey, s.CompensateIdempotencyKey, nullableString(s.ClientCallKey),
		nonEmptyJSON(s.InputJSON), nullableJSON(s.OutputJSON),
		nullableString(s.LeaseOwner), nullableTimePtr(s.LeaseExpiresAt), nullableTimePtr(s.GateExpiresAt),
		nullableTimePtr(s.UndoDeadlineAt), s.CreatedAt.UTC(), s.UpdatedAt.UTC(),
	)
	return mapPGError(err)
}

func (t *postgresTx) GetStep(ctx context.Context, runID string, stepSeq int) (*Step, error) {
	row := t.tx.QueryRow(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps WHERE run_id = $1 AND step_seq = $2`,
		runID, stepSeq,
	)
	return scanPGStep(row)
}

func (t *postgresTx) GetStepByClientCallKey(ctx context.Context, runID, clientCallKey string) (*Step, error) {
	row := t.tx.QueryRow(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps WHERE run_id = $1 AND client_call_key = $2`,
		runID, clientCallKey,
	)
	return scanPGStep(row)
}

func (t *postgresTx) ListSteps(ctx context.Context, runID string) ([]*Step, error) {
	rows, err := t.tx.Query(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps WHERE run_id = $1 ORDER BY step_seq ASC`,
		runID,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []*Step
	for rows.Next() {
		s, err := scanPGStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) SetStepGateExpiry(ctx context.Context, runID string, stepSeq int, expiresAt *time.Time, updatedAt time.Time) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE steps SET gate_expires_at = $1, updated_at = $2
		 WHERE run_id = $3 AND step_seq = $4`,
		nullableTimePtr(expiresAt), updatedAt.UTC(), runID, stepSeq,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *postgresTx) SetStepUndoDeadline(ctx context.Context, runID string, stepSeq int, deadline *time.Time, updatedAt time.Time) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE steps SET undo_deadline_at = $1, updated_at = $2
		 WHERE run_id = $3 AND step_seq = $4`,
		nullableTimePtr(deadline), updatedAt.UTC(), runID, stepSeq,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *postgresTx) ListExpiredGateSteps(ctx context.Context, now time.Time, limit int) ([]*Step, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := t.tx.Query(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps
		 WHERE state = 'AWAITING_GATE'
		   AND gate_expires_at IS NOT NULL
		   AND gate_expires_at <= $1
		 ORDER BY gate_expires_at ASC
		 LIMIT $2`,
		now.UTC(), limit,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()
	var out []*Step
	for rows.Next() {
		s, err := scanPGStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) UpdateStepState(ctx context.Context, runID string, stepSeq int, state string, outputJSON []byte, updatedAt time.Time) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE steps SET state = $1, output_json = $2, updated_at = $3
		 WHERE run_id = $4 AND step_seq = $5`,
		state, nullableJSON(outputJSON), updatedAt.UTC(), runID, stepSeq,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *postgresTx) AcquireStepLease(ctx context.Context, runID string, stepSeq int, owner string, now, leaseUntil time.Time) error {
	nowUTC := now.UTC()
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE steps
		 SET lease_owner = $1, lease_expires_at = $2, updated_at = $3
		 WHERE run_id = $4 AND step_seq = $5
		   AND (lease_owner IS NULL OR lease_owner = $1 OR lease_expires_at <= $3)`,
		owner, leaseUntil.UTC(), nowUTC, runID, stepSeq,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	if _, err := t.GetStep(ctx, runID, stepSeq); err != nil {
		return err
	}
	return fmt.Errorf("%w: step %s:%d is leased by another owner", ErrConflict, runID, stepSeq)
}

func (t *postgresTx) ClearStepLease(ctx context.Context, runID string, stepSeq int, owner string, updatedAt time.Time) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE steps
		 SET lease_owner = NULL, lease_expires_at = NULL, updated_at = $1
		 WHERE run_id = $2 AND step_seq = $3 AND lease_owner = $4`,
		updatedAt.UTC(), runID, stepSeq, owner,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	if _, err := t.GetStep(ctx, runID, stepSeq); err != nil {
		return err
	}
	return fmt.Errorf("%w: step %s:%d is not leased by %q", ErrConflict, runID, stepSeq, owner)
}

func (t *postgresTx) ListExpiredStepLeases(ctx context.Context, states []string, now time.Time, limit int) ([]*Step, error) {
	if len(states) == 0 || limit <= 0 {
		return nil, nil
	}
	rows, err := t.tx.Query(
		ctx,
		`SELECT id, run_id, step_seq, tool_name, reversibility, state,
		        forward_idempotency_key, compensate_idempotency_key, client_call_key,
		        input_json, output_json, lease_owner, lease_expires_at, gate_expires_at,
		        undo_deadline_at, created_at, updated_at
		 FROM steps
		 WHERE state = ANY($1)
		   AND lease_expires_at IS NOT NULL
		   AND lease_expires_at <= $2
		 ORDER BY lease_expires_at ASC
		 LIMIT $3`,
		states, now.UTC(), limit,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []*Step
	for rows.Next() {
		s, err := scanPGStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) SavePreSnapshot(ctx context.Context, snap *PreSnapshot) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO pre_snapshots (id, run_id, step_seq, payload_json, captured_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		snap.ID, snap.RunID, snap.StepSeq, nonEmptyJSON(snap.PayloadJSON), snap.CapturedAt.UTC(),
	)
	return mapPGError(err)
}

func (t *postgresTx) GetPreSnapshot(ctx context.Context, runID string, stepSeq int) (*PreSnapshot, error) {
	var snap PreSnapshot
	err := t.tx.QueryRow(
		ctx,
		`SELECT id, run_id, step_seq, payload_json, captured_at
		 FROM pre_snapshots WHERE run_id = $1 AND step_seq = $2`,
		runID, stepSeq,
	).Scan(&snap.ID, &snap.RunID, &snap.StepSeq, &snap.PayloadJSON, &snap.CapturedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	snap.CapturedAt = snap.CapturedAt.UTC()
	return &snap, nil
}

func (t *postgresTx) EnqueueOutbox(ctx context.Context, entry *OutboxEntry) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO outbox_queue (
			id, run_id, step_seq, status, dispatch_after,
			lease_owner, lease_expires_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		entry.ID, entry.RunID, entry.StepSeq, entry.Status, entry.DispatchAfter.UTC(),
		nullableString(entry.LeaseOwner), nullableTimePtr(entry.LeaseExpiresAt),
		entry.CreatedAt.UTC(), entry.UpdatedAt.UTC(),
	)
	return mapPGError(err)
}

func (t *postgresTx) GetOutboxByStep(ctx context.Context, runID string, stepSeq int) (*OutboxEntry, error) {
	var e OutboxEntry
	var leaseOwner *string
	err := t.tx.QueryRow(
		ctx,
		`SELECT id, run_id, step_seq, status, dispatch_after,
		        lease_owner, lease_expires_at, created_at, updated_at
		 FROM outbox_queue WHERE run_id = $1 AND step_seq = $2 ORDER BY created_at DESC LIMIT 1`,
		runID, stepSeq,
	).Scan(&e.ID, &e.RunID, &e.StepSeq, &e.Status, &e.DispatchAfter, &leaseOwner, &e.LeaseExpiresAt, &e.CreatedAt, &e.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	if leaseOwner != nil {
		e.LeaseOwner = *leaseOwner
	}
	e.DispatchAfter = e.DispatchAfter.UTC()
	if e.LeaseExpiresAt != nil {
		u := e.LeaseExpiresAt.UTC()
		e.LeaseExpiresAt = &u
	}
	e.CreatedAt = e.CreatedAt.UTC()
	e.UpdatedAt = e.UpdatedAt.UTC()
	return &e, nil
}

func (t *postgresTx) GetDLQEntry(ctx context.Context, id string) (*DLQEntry, error) {
	var e DLQEntry
	var note *string
	err := t.tx.QueryRow(
		ctx,
		`SELECT id, run_id, step_seq, reason, expected_state_json,
		        observed_state_json, error_detail, resolved_at, resolution_note, created_at
		 FROM dlq_entries WHERE id = $1`,
		id,
	).Scan(&e.ID, &e.RunID, &e.StepSeq, &e.Reason, &e.ExpectedStateJSON, &e.ObservedStateJSON, &e.ErrorDetail, &e.ResolvedAt, &note, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	if note != nil {
		e.ResolutionNote = *note
	}
	if e.ResolvedAt != nil {
		u := e.ResolvedAt.UTC()
		e.ResolvedAt = &u
	}
	e.CreatedAt = e.CreatedAt.UTC()
	return &e, nil
}

// ClaimOutboxBatch atomically claims both due HELD entries and expired DISPATCHING
// entries in a single CTE using FOR UPDATE SKIP LOCKED.
func (t *postgresTx) ClaimOutboxBatch(ctx context.Context, workerID string, now, leaseUntil time.Time, limit int) ([]*OutboxEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := t.tx.Query(
		ctx,
		`WITH claimed AS (
			SELECT id FROM outbox_queue
			WHERE (status = 'HELD' AND dispatch_after <= $1)
			   OR (status = 'DISPATCHING' AND lease_expires_at <= $1)
			ORDER BY dispatch_after ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE outbox_queue o
		SET status = 'DISPATCHING',
		    lease_owner = $3,
		    lease_expires_at = $4,
		    updated_at = $1
		FROM claimed
		WHERE o.id = claimed.id
		RETURNING o.id, o.run_id, o.step_seq, o.status, o.dispatch_after,
		          o.lease_owner, o.lease_expires_at, o.created_at, o.updated_at`,
		now.UTC(), limit, workerID, leaseUntil.UTC(),
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []*OutboxEntry
	for rows.Next() {
		var e OutboxEntry
		var leaseOwner *string
		if err := rows.Scan(
			&e.ID, &e.RunID, &e.StepSeq, &e.Status, &e.DispatchAfter,
			&leaseOwner, &e.LeaseExpiresAt, &e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		if leaseOwner != nil {
			e.LeaseOwner = *leaseOwner
		}
		e.DispatchAfter = e.DispatchAfter.UTC()
		if e.LeaseExpiresAt != nil {
			u := e.LeaseExpiresAt.UTC()
			e.LeaseExpiresAt = &u
		}
		e.CreatedAt = e.CreatedAt.UTC()
		e.UpdatedAt = e.UpdatedAt.UTC()
		out = append(out, &e)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) UpdateOutboxStatus(ctx context.Context, id, status string, updatedAt time.Time) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE outbox_queue SET status = $1, updated_at = $2 WHERE id = $3`,
		status, updatedAt.UTC(), id,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *postgresTx) CancelRunOutbox(ctx context.Context, runID string, updatedAt time.Time) (int64, error) {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE outbox_queue SET status = 'CANCELLED', updated_at = $1
		 WHERE run_id = $2 AND status = 'HELD'`,
		updatedAt.UTC(), runID,
	)
	if err != nil {
		return 0, mapPGError(err)
	}
	return tag.RowsAffected(), nil
}

func (t *postgresTx) CreateDLQEntry(ctx context.Context, entry *DLQEntry) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO dlq_entries (
			id, run_id, step_seq, reason, expected_state_json,
			observed_state_json, error_detail, resolved_at, resolution_note, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		entry.ID, entry.RunID, entry.StepSeq, entry.Reason,
		nullableJSON(entry.ExpectedStateJSON), nullableJSON(entry.ObservedStateJSON),
		entry.ErrorDetail, nullableTimePtr(entry.ResolvedAt),
		nullableString(entry.ResolutionNote), entry.CreatedAt.UTC(),
	)
	return mapPGError(err)
}

func (t *postgresTx) ListDLQEntries(ctx context.Context, unresolvedOnly bool) ([]*DLQEntry, error) {
	query := `SELECT id, run_id, step_seq, reason, expected_state_json,
	                 observed_state_json, error_detail, resolved_at, resolution_note, created_at
	          FROM dlq_entries`
	if unresolvedOnly {
		query += ` WHERE resolved_at IS NULL`
	}
	query += ` ORDER BY created_at ASC`

	rows, err := t.tx.Query(ctx, query)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []*DLQEntry
	for rows.Next() {
		var e DLQEntry
		var note *string
		if err := rows.Scan(
			&e.ID, &e.RunID, &e.StepSeq, &e.Reason,
			&e.ExpectedStateJSON, &e.ObservedStateJSON, &e.ErrorDetail,
			&e.ResolvedAt, &note, &e.CreatedAt,
		); err != nil {
			return nil, mapPGError(err)
		}
		if note != nil {
			e.ResolutionNote = *note
		}
		if e.ResolvedAt != nil {
			u := e.ResolvedAt.UTC()
			e.ResolvedAt = &u
		}
		e.CreatedAt = e.CreatedAt.UTC()
		out = append(out, &e)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) ResolveDLQEntry(ctx context.Context, id string, resolvedAt time.Time, note string) error {
	tag, err := t.tx.Exec(
		ctx,
		`UPDATE dlq_entries SET resolved_at = $1, resolution_note = $2 WHERE id = $3`,
		resolvedAt.UTC(), note, id,
	)
	if err != nil {
		return mapPGError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *postgresTx) AppendAuditEvent(ctx context.Context, ev *AuditEvent) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO audit_events (
			id, run_id, seq, step_seq, state_from, state_to,
			payload_json, prev_hash, event_hash, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		ev.ID, ev.RunID, ev.Seq, ev.StepSeq, ev.StateFrom, ev.StateTo,
		nonEmptyJSON(ev.PayloadJSON), ev.PrevHash, ev.EventHash, ev.CreatedAt.UTC(),
	)
	return mapPGError(err)
}

// GetLatestAuditEvent locks the latest row with FOR UPDATE so concurrent audit
// appends for the same run_id serialize cleanly.
func (t *postgresTx) GetLatestAuditEvent(ctx context.Context, runID string) (*AuditEvent, error) {
	row := t.tx.QueryRow(
		ctx,
		`SELECT id, run_id, seq, step_seq, state_from, state_to,
		        payload_json, prev_hash, event_hash, created_at
		 FROM audit_events WHERE run_id = $1 ORDER BY seq DESC LIMIT 1 FOR UPDATE`,
		runID,
	)
	return scanPGAudit(row)
}

func (t *postgresTx) ListAuditEvents(ctx context.Context, runID string) ([]*AuditEvent, error) {
	rows, err := t.tx.Query(
		ctx,
		`SELECT id, run_id, seq, step_seq, state_from, state_to,
		        payload_json, prev_hash, event_hash, created_at
		 FROM audit_events WHERE run_id = $1 ORDER BY seq ASC`,
		runID,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()

	var out []*AuditEvent
	for rows.Next() {
		ev, err := scanPGAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) GetToolBreaker(ctx context.Context, toolName string) (*ToolBreaker, error) {
	row := t.tx.QueryRow(
		ctx,
		`SELECT tool_name, state, consecutive_undo_failures, threshold, tripped_at, last_error_redacted, updated_at
		 FROM tool_circuit_breakers WHERE tool_name = $1`,
		toolName,
	)
	return scanPGBreaker(row)
}

func (t *postgresTx) UpsertToolBreaker(ctx context.Context, b *ToolBreaker) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO tool_circuit_breakers (
			tool_name, state, consecutive_undo_failures, threshold, tripped_at, last_error_redacted, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT(tool_name) DO UPDATE SET
			state = EXCLUDED.state,
			consecutive_undo_failures = EXCLUDED.consecutive_undo_failures,
			threshold = EXCLUDED.threshold,
			tripped_at = EXCLUDED.tripped_at,
			last_error_redacted = EXCLUDED.last_error_redacted,
			updated_at = EXCLUDED.updated_at`,
		b.ToolName, b.State, b.ConsecutiveUndoFailures, b.Threshold,
		nullableTimePtr(b.TrippedAt), b.LastErrorRedacted, b.UpdatedAt.UTC(),
	)
	return mapPGError(err)
}

func (t *postgresTx) ListToolBreakers(ctx context.Context) ([]*ToolBreaker, error) {
	rows, err := t.tx.Query(
		ctx,
		`SELECT tool_name, state, consecutive_undo_failures, threshold, tripped_at, last_error_redacted, updated_at
		 FROM tool_circuit_breakers ORDER BY tool_name ASC`,
	)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()
	var out []*ToolBreaker
	for rows.Next() {
		b, scanErr := scanPGBreaker(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, b)
	}
	return out, mapPGError(rows.Err())
}

func (t *postgresTx) RecordToolBreakerReset(ctx context.Context, entry *ToolBreakerAudit) error {
	_, err := t.tx.Exec(
		ctx,
		`INSERT INTO tool_breaker_audit (
			id, tool_name, reset_at, actor, reason, verified_by_manifest, forced
		) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		entry.ID, entry.ToolName, entry.ResetAt.UTC(),
		entry.Actor, entry.Reason, entry.VerifiedByManifest, entry.Forced,
	)
	return mapPGError(err)
}

func (t *postgresTx) ListToolBreakerAudits(ctx context.Context, toolName string) ([]*ToolBreakerAudit, error) {
	query := `SELECT id, tool_name, reset_at, actor, reason, verified_by_manifest, forced FROM tool_breaker_audit`
	var args []any
	if toolName != "" {
		query += ` WHERE tool_name = $1`
		args = append(args, toolName)
	}
	query += ` ORDER BY reset_at DESC`
	rows, err := t.tx.Query(ctx, query, args...)
	if err != nil {
		return nil, mapPGError(err)
	}
	defer rows.Close()
	var out []*ToolBreakerAudit
	for rows.Next() {
		var a ToolBreakerAudit
		if err := rows.Scan(&a.ID, &a.ToolName, &a.ResetAt, &a.Actor, &a.Reason, &a.VerifiedByManifest, &a.Forced); err != nil {
			return nil, mapPGError(err)
		}
		a.ResetAt = a.ResetAt.UTC()
		out = append(out, &a)
	}
	return out, mapPGError(rows.Err())
}

func scanPGBreaker(row scanner) (*ToolBreaker, error) {
	var b ToolBreaker
	err := row.Scan(
		&b.ToolName, &b.State, &b.ConsecutiveUndoFailures, &b.Threshold,
		&b.TrippedAt, &b.LastErrorRedacted, &b.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	if b.TrippedAt != nil {
		u := b.TrippedAt.UTC()
		b.TrippedAt = &u
	}
	b.UpdatedAt = b.UpdatedAt.UTC()
	return &b, nil
}

func scanPGStep(row scanner) (*Step, error) {
	var s Step
	var leaseOwner, clientCallKey *string
	err := row.Scan(
		&s.ID, &s.RunID, &s.StepSeq, &s.ToolName, &s.Reversibility, &s.State,
		&s.ForwardIdempotencyKey, &s.CompensateIdempotencyKey, &clientCallKey,
		&s.InputJSON, &s.OutputJSON, &leaseOwner, &s.LeaseExpiresAt, &s.GateExpiresAt,
		&s.UndoDeadlineAt, &s.CreatedAt, &s.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	if clientCallKey != nil {
		s.ClientCallKey = *clientCallKey
	}
	if leaseOwner != nil {
		s.LeaseOwner = *leaseOwner
	}
	if s.LeaseExpiresAt != nil {
		u := s.LeaseExpiresAt.UTC()
		s.LeaseExpiresAt = &u
	}
	if s.GateExpiresAt != nil {
		u := s.GateExpiresAt.UTC()
		s.GateExpiresAt = &u
	}
	if s.UndoDeadlineAt != nil {
		u := s.UndoDeadlineAt.UTC()
		s.UndoDeadlineAt = &u
	}
	s.CreatedAt = s.CreatedAt.UTC()
	s.UpdatedAt = s.UpdatedAt.UTC()
	return &s, nil
}

func scanPGAudit(row scanner) (*AuditEvent, error) {
	var ev AuditEvent
	err := row.Scan(
		&ev.ID, &ev.RunID, &ev.Seq, &ev.StepSeq, &ev.StateFrom, &ev.StateTo,
		&ev.PayloadJSON, &ev.PrevHash, &ev.EventHash, &ev.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, mapPGError(err)
	}
	ev.CreatedAt = ev.CreatedAt.UTC()
	return &ev, nil
}

func mapPGError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001":
			return fmt.Errorf("%w: %v", ErrSerializationFailure, err)
		case "23505":
			return fmt.Errorf("%w: %v", ErrAlreadyExists, err)
		case "23503", "23514":
			return fmt.Errorf("%w: %v", ErrConstraintViolation, err)
		}
	}
	return err
}

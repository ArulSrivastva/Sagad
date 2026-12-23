-- Sagad run-ledger initial schema (SQLite WAL mode)
-- All timestamps are stored as UTC INTEGER Unix nanoseconds so ordering
-- and range comparisons in SQLite are exact (no variable-length RFC3339 strings).

CREATE TABLE IF NOT EXISTS runs (
    run_id         TEXT PRIMARY KEY,
    status         TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    on_failure     TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS steps (
    id                         TEXT PRIMARY KEY,
    run_id                     TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    step_seq                   INTEGER NOT NULL CHECK (step_seq >= 1),
    tool_name                  TEXT NOT NULL,
    reversibility              TEXT NOT NULL,
    state                      TEXT NOT NULL,
    forward_idempotency_key    TEXT NOT NULL UNIQUE,
    compensate_idempotency_key TEXT NOT NULL UNIQUE,
    input_json                 TEXT NOT NULL,
    output_json                TEXT,
    lease_owner                TEXT,
    lease_expires_at           INTEGER,
    created_at                 INTEGER NOT NULL,
    updated_at                 INTEGER NOT NULL,
    UNIQUE (run_id, step_seq)
);

CREATE INDEX IF NOT EXISTS idx_steps_run_seq ON steps (run_id, step_seq);
CREATE INDEX IF NOT EXISTS idx_steps_state_lease ON steps (state, lease_expires_at);

CREATE TABLE IF NOT EXISTS pre_snapshots (
    id           TEXT PRIMARY KEY,
    run_id       TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    step_seq     INTEGER NOT NULL CHECK (step_seq >= 1),
    payload_json TEXT NOT NULL,
    captured_at  INTEGER NOT NULL,
    UNIQUE (run_id, step_seq)
);

CREATE TABLE IF NOT EXISTS outbox_queue (
    id               TEXT PRIMARY KEY,
    run_id           TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    step_seq         INTEGER NOT NULL CHECK (step_seq >= 1),
    status           TEXT NOT NULL CHECK (status IN ('HELD', 'DISPATCHING', 'DISPATCHED', 'CANCELLED')),
    dispatch_after   INTEGER NOT NULL,
    lease_owner      TEXT,
    lease_expires_at INTEGER,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_status_dispatch ON outbox_queue (status, dispatch_after);
CREATE INDEX IF NOT EXISTS idx_outbox_lease ON outbox_queue (status, lease_expires_at);

CREATE TABLE IF NOT EXISTS dlq_entries (
    id                  TEXT PRIMARY KEY,
    run_id              TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    step_seq            INTEGER NOT NULL CHECK (step_seq >= 1),
    reason              TEXT NOT NULL,
    expected_state_json TEXT,
    observed_state_json TEXT,
    error_detail        TEXT NOT NULL,
    resolved_at         INTEGER,
    resolution_note     TEXT,
    created_at          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id           TEXT PRIMARY KEY,
    run_id       TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    seq          INTEGER NOT NULL CHECK (seq >= 1),
    step_seq     INTEGER NOT NULL,
    state_from   TEXT NOT NULL,
    state_to     TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL,
    event_hash   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    UNIQUE (run_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_audit_run_seq ON audit_events (run_id, seq);

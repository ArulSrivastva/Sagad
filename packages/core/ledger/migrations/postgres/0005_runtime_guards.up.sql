ALTER TABLE runs DROP CONSTRAINT IF EXISTS chk_runs_status;
ALTER TABLE runs ADD CONSTRAINT chk_runs_status CHECK (
    status IN (
        'RUNNING',
        'AWAITING_GATE',
        'COMPLETED',
        'ROLLING_BACK',
        'COMPENSATING',
        'COMPENSATED',
        'PARTIALLY_COMPENSATED',
        'UNDO_WINDOW_EXPIRED',
        'FAILED',
        'ABORTED'
    )
);

ALTER TABLE steps ADD COLUMN IF NOT EXISTS undo_deadline_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS tool_circuit_breakers (
    tool_name                 TEXT PRIMARY KEY,
    state                     TEXT NOT NULL CHECK (state IN ('CLOSED', 'OPEN_REQUIRE_APPROVAL')),
    consecutive_undo_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_undo_failures >= 0),
    threshold                 INTEGER NOT NULL DEFAULT 3 CHECK (threshold >= 1),
    tripped_at                TIMESTAMPTZ,
    last_error_redacted       TEXT NOT NULL DEFAULT '',
    updated_at                TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_breaker_audit (
    id                   TEXT PRIMARY KEY,
    tool_name            TEXT NOT NULL,
    reset_at             TIMESTAMPTZ NOT NULL,
    actor                TEXT NOT NULL,
    reason               TEXT NOT NULL,
    verified_by_manifest TEXT NOT NULL DEFAULT '',
    forced               BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_tool_breaker_audit_tool ON tool_breaker_audit (tool_name, reset_at);

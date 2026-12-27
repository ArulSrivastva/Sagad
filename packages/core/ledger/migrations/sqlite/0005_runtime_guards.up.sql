ALTER TABLE steps ADD COLUMN undo_deadline_at INTEGER;

CREATE TABLE IF NOT EXISTS tool_circuit_breakers (
    tool_name                 TEXT PRIMARY KEY,
    state                     TEXT NOT NULL CHECK (state IN ('CLOSED', 'OPEN_REQUIRE_APPROVAL')),
    consecutive_undo_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_undo_failures >= 0),
    threshold                 INTEGER NOT NULL DEFAULT 3 CHECK (threshold >= 1),
    tripped_at                INTEGER,
    last_error_redacted       TEXT NOT NULL DEFAULT '',
    updated_at                INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_breaker_audit (
    id                   TEXT PRIMARY KEY,
    tool_name            TEXT NOT NULL,
    reset_at             INTEGER NOT NULL,
    actor                TEXT NOT NULL,
    reason               TEXT NOT NULL,
    verified_by_manifest TEXT NOT NULL DEFAULT '',
    forced               INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_tool_breaker_audit_tool ON tool_breaker_audit (tool_name, reset_at);

DROP INDEX IF EXISTS idx_tool_breaker_audit_tool;
DROP TABLE IF EXISTS tool_breaker_audit;
DROP TABLE IF EXISTS tool_circuit_breakers;
ALTER TABLE steps DROP COLUMN IF EXISTS undo_deadline_at;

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
        'FAILED',
        'ABORTED'
    )
);

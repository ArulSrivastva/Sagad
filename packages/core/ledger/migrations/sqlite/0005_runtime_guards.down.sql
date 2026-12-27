DROP INDEX IF EXISTS idx_tool_breaker_audit_tool;
DROP TABLE IF EXISTS tool_breaker_audit;
DROP TABLE IF EXISTS tool_circuit_breakers;
ALTER TABLE steps DROP COLUMN undo_deadline_at;

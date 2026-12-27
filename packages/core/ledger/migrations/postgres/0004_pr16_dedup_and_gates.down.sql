ALTER TABLE steps DROP COLUMN IF EXISTS gate_expires_at;
DROP INDEX IF EXISTS idx_steps_run_client_call_key;
ALTER TABLE steps DROP COLUMN IF EXISTS client_call_key;

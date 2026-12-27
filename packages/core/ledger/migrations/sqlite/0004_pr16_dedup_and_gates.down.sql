DROP INDEX IF EXISTS idx_steps_run_client_call_key;
ALTER TABLE steps DROP COLUMN gate_expires_at;
ALTER TABLE steps DROP COLUMN client_call_key;

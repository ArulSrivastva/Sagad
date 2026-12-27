ALTER TABLE steps ADD COLUMN client_call_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_steps_run_client_call_key
    ON steps (run_id, client_call_key)
    WHERE client_call_key IS NOT NULL;
ALTER TABLE steps ADD COLUMN gate_expires_at TIMESTAMPTZ;

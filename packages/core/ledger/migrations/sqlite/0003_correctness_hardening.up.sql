ALTER TABLE runs ADD COLUMN agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE runs ADD COLUMN next_step_seq INTEGER NOT NULL DEFAULT 1;

UPDATE runs
SET next_step_seq = COALESCE(
    (SELECT MAX(step_seq) + 1 FROM steps WHERE steps.run_id = runs.run_id),
    1
);

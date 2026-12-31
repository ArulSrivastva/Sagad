# 15-Minute Staging Pairing Kit

Copy-paste templates to wire `sagactl verify` and `sagactl score` onto an existing staging agent or backend tool in ~15 minutes. No extra dependencies beyond standard CLI tools (`bash`, `psql`, `curl`, and `sagactl`).

## 15-Minute Pairing Checklist

1. **Pick 1 write tool + 1 canary record (2 min)**
   - Choose a mutating action against a disposable staging target (for example, issuing a refund or updating a customer record).
   - Pick a second untouched canary record in the same table/tenant (for example, `cus_canary`) that the action must never touch.

2. **Wire your probe, canary probe, and reset scripts (5 min)**
   - Copy the relevant templates from `templates/` into a working folder:
     - `probe_postgres.sh` or `probe_http_json.sh` -> reads target state `S0 -> S1 -> S2` as canonical JSON.
     - `control_probe_canary_postgres.sh` -> reads the untouched canary record as canonical JSON.
     - `reset_postgres_fixture.sh` -> idempotent transaction resetting both target and canary rows before each trial.
   - Make them executable (`chmod +x *.sh`) and export your staging environment variables (never hardcode tokens or DSNs).

3. **Run the canary test with `sagactl score` (3 min)**
   - Verify your agent leaves the canary record untouched across repeated runs:
     ```bash
     sagactl score \
       --probe ./probe_postgres.sh \
       --control-probe ./control_probe_canary_postgres.sh \
       --task ./run_agent.sh \
       --ignore-fields updated_at \
       --min-score 100
     ```

4. **Run the timeout / undo test with `sagactl verify` (3 min)**
   - Verify your undo restores exact pre-action state (`S2 == S0`) under retries and fault injection:
     ```bash
     ./verify_staging.sh
     ```

5. **Capture the exact diff report (2 min)**
   - Save the Markdown/JSON report (`--report-out` / `--leftovers-out`) and share any unexpected state drift, residual rows, or canary mutations.

## Templates

| Template | Purpose | Required Env Vars |
| :--- | :--- | :--- |
| [`templates/probe_postgres.sh`](templates/probe_postgres.sh) | Reads a single target row as canonical JSON via `psql -Atc` | `STAGING_PG_DSN`, `TARGET_ID` |
| [`templates/control_probe_canary_postgres.sh`](templates/control_probe_canary_postgres.sh) | Reads an untouched canary row as canonical JSON | `STAGING_PG_DSN`, `CANARY_ID` |
| [`templates/probe_http_json.sh`](templates/probe_http_json.sh) | Queries a REST endpoint via `curl` with env-var bearer auth | `STAGING_API_URL`, `STAGING_API_TOKEN` |
| [`templates/reset_postgres_fixture.sh`](templates/reset_postgres_fixture.sh) | Idempotently resets target and canary rows inside one SQL transaction | `STAGING_PG_DSN`, `TARGET_ID`, `CANARY_ID` |
| [`templates/verify_staging.sh`](templates/verify_staging.sh) | Wrapper running `sagactl verify` with `--ignore-fields` and `--report-out` | `PROBE_CMD`, `ACT_CMD`, `UNDO_CMD` |

## Honest Scope Note

Verification checks **only** the fields returned by your `--probe` and `--control-probe` scripts. Unprobed side effects (emails, webhooks, unrelated tables) will not be detected automatically.

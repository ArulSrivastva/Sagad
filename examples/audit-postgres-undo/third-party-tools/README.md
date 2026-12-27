# Third-Party Postgres Undo Audit Harness

Use `sagactl verify --probe / --act / --undo --control-probe` to crash-test existing Postgres undo tools and SQL migrations without building another undo engine.

## Files
- `probe.sh` — dumps sorted schema tables, indexes, and row counts from `$PG_AUDIT_SCHEMA` as deterministic JSON.
- `control_probe.sh` — same probe against an untouched `$PG_CONTROL_SCHEMA` so `--control-probe` catches any orphan table, index, or drift left behind.

## Plugging In External Tools
- **agent-undo / rowback / agent-backtrack:** point `--act` at your mutating command and `--undo` at the tool's rollback command; `sagactl verify` asserts `S2 == S0` and `S2 == S_control`, replays `--undo` twice (`IDEMPOTENT_UNDO_REPEAT`), and retries `--act` with identical `SAGAD_CALL_KEY` (`CLIENT_RETRY_DEDUP`).
- **pgEdge `pgVolvra` (plain SQL extension):** enable tracking with `SELECT volvra.enable('public', 'your_table');` before `--act`, and in `--undo` execute `SELECT volvra.undo(..., confirm => true);` (`pgVolvra` requires `confirm => true` to execute rollback).

```bash
sagactl verify \
  --probe examples/audit-postgres-undo/third-party-tools/probe.sh \
  --control-probe examples/audit-postgres-undo/third-party-tools/control_probe.sh \
  --act ./your_act.sh \
  --undo ./your_undo.sh
```

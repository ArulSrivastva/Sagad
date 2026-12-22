## Summary
- **Phase / PR:** (e.g., Phase 2 / PR #5)
- **What changed:** Brief technical summary of files and behavior.
- **Spec / Migration Impact:** None | Updates `schemas/ocs-v0.1.json` | Adds SQL migration.

## Guardrail Verification Checklist
- [ ] `packages/core` and `cmd/` contain zero imports from `packages/ee`.
- [ ] All step state changes and `audit_events` writes occur in a single SQL transaction.
- [ ] No raw secrets or unredacted auth headers appear in logs, errors, or `audit_events`.
- [ ] SQL queries in drivers use parameterized placeholders (`$1, $2`) only.
- [ ] `go test -race ./...` passes on both SQLite WAL and PostgreSQL 16.
- [ ] New failure paths fail closed (`DENY` / `COMPENSATION_FAILED_DLQ`), never pass-through.

## Test Evidence
Paste key `go test -race` or `sagactl` output below.

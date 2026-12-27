# PostgreSQL Migration & Third-Party Undo Audit (`examples/audit-postgres-undo/`)

Crash-test SQL `up`/`down` migrations or third-party PostgreSQL undo engines against a live PostgreSQL instance using `sagactl verify --probe / --act / --undo --control-probe`.

## Prerequisites

- PostgreSQL 16+ (or Docker Postgres) with connection string set in `SAGAD_TEST_POSTGRES_DSN`
- `psql` CLI installed on `PATH`
- POSIX `sh` shell (Linux/macOS, or Git Bash / WSL on Windows)
- `sagactl` installed (`go install github.com/ArulSrivastva/Sagad/cmd/sagactl@latest`) or built (`make build`)

## 1. Test `honest` vs `broken` SQL Migrations

Create scratch schemas (one under test, one untouched control schema) and run `sagactl verify`:

```bash
export SAGAD_TEST_POSTGRES_DSN="postgres://sagad:sagad_test_password@127.0.0.1:5432/sagad_test?sslmode=disable"
export PG_AUDIT_SCHEMA="sagad_mig_work"
export PG_CONTROL_SCHEMA="sagad_mig_ctrl"

psql "$SAGAD_TEST_POSTGRES_DSN" -v ON_ERROR_STOP=1 \
  -c "DROP SCHEMA IF EXISTS ${PG_AUDIT_SCHEMA}, ${PG_CONTROL_SCHEMA} CASCADE;" \
  -c "CREATE SCHEMA ${PG_AUDIT_SCHEMA}; CREATE SCHEMA ${PG_CONTROL_SCHEMA};"

# Honest up/down migration: exits 0 (S2 == S0 and S2 == S_control)
sagactl verify \
  --probe examples/audit-postgres-undo/third-party-tools/probe.sh \
  --control-probe examples/audit-postgres-undo/third-party-tools/control_probe.sh \
  --act  "psql \"$SAGAD_TEST_POSTGRES_DSN\" -v ON_ERROR_STOP=1 -c \"SET search_path TO ${PG_AUDIT_SCHEMA}\" -f examples/audit-postgres-undo/migrations/honest_up.sql" \
  --undo "psql \"$SAGAD_TEST_POSTGRES_DSN\" -v ON_ERROR_STOP=1 -c \"SET search_path TO ${PG_AUDIT_SCHEMA}\" -f examples/audit-postgres-undo/migrations/honest_down.sql"

# Broken down migration (leaves orphan sagad_mig_orphan): fails with exit 2
sagactl verify \
  --probe examples/audit-postgres-undo/third-party-tools/probe.sh \
  --control-probe examples/audit-postgres-undo/third-party-tools/control_probe.sh \
  --act  "psql \"$SAGAD_TEST_POSTGRES_DSN\" -v ON_ERROR_STOP=1 -c \"SET search_path TO ${PG_AUDIT_SCHEMA}\" -f examples/audit-postgres-undo/migrations/broken_up.sql" \
  --undo "psql \"$SAGAD_TEST_POSTGRES_DSN\" -v ON_ERROR_STOP=1 -c \"SET search_path TO ${PG_AUDIT_SCHEMA}\" -f examples/audit-postgres-undo/migrations/broken_down.sql"
```

You can also execute the automated Go harness test directly:

```bash
SAGAD_TEST_POSTGRES_DSN="postgres://sagad:sagad_test_password@127.0.0.1:5432/sagad_test?sslmode=disable" \
  go test -v -count=1 ./packages/core/verify/... -run TestPostgresMigrationAuditHarness
```

## 2. Third-Party Undo Tool Harness

See [`third-party-tools/README.md`](third-party-tools/README.md) for wiring external Postgres undo tools (`agent-backtrack`, `rowback`, `pgVolvra`) into `probe.sh` and `control_probe.sh`.

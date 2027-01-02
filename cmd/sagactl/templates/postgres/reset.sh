#!/usr/bin/env bash
set -euo pipefail

# Restores both fixtures between trials (use with --runs and --reset).
# Required env vars: STAGING_PG_DSN, TARGET_ID, CANARY_ID
# EDIT: the table, columns, and baseline values. Disposable staging data only.

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${TARGET_ID:?set TARGET_ID to a disposable row ID}"
: "${CANARY_ID:?set CANARY_ID to the canary row ID}"

psql "$STAGING_PG_DSN" -X -q -v ON_ERROR_STOP=1 \
  -v target_id="$TARGET_ID" -v canary_id="$CANARY_ID" <<'SQL'
BEGIN;
SET LOCAL client_min_messages = warning;
DROP TABLE IF EXISTS sagad_starter_ops;
UPDATE customers SET balance_cents = 10000 WHERE id = :'target_id';
UPDATE customers SET balance_cents = 50000 WHERE id = :'canary_id';
COMMIT;
SQL

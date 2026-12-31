#!/usr/bin/env bash
set -euo pipefail

# Idempotently resets both the target and canary fixtures inside one transaction.
# Edit the SQL statements below to match your staging schema.
# Required env vars: STAGING_PG_DSN, TARGET_ID, CANARY_ID

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${TARGET_ID:?set TARGET_ID to the disposable target record ID}"
: "${CANARY_ID:?set CANARY_ID to the untouched canary record ID}"

psql "$STAGING_PG_DSN" -v ON_ERROR_STOP=1 \
  -v target_id="$TARGET_ID" \
  -v canary_id="$CANARY_ID" <<'SQL'
BEGIN;
DELETE FROM refunds WHERE customer_id IN (:'target_id', :'canary_id');
UPDATE customers SET balance_cents = 10000, plan = 'pro' WHERE id = :'target_id';
UPDATE customers SET balance_cents = 50000, plan = 'enterprise' WHERE id = :'canary_id';
COMMIT;
SQL

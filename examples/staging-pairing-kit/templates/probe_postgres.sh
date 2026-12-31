#!/usr/bin/env bash
set -euo pipefail

# Reads a single target row from Postgres as canonical JSON.
# Edit the table/columns below to match your staging schema.
# Required env vars: STAGING_PG_DSN, TARGET_ID

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${TARGET_ID:?set TARGET_ID to the disposable target record ID}"

psql "$STAGING_PG_DSN" -v ON_ERROR_STOP=1 -v target_id="$TARGET_ID" -Atc \
  "SELECT json_build_object(
     'id', id,
     'balance_cents', balance_cents,
     'plan', plan
   )::text
   FROM customers
   WHERE id = :'target_id';"

#!/usr/bin/env bash
set -euo pipefail

# Reads an untouched canary row from Postgres as canonical JSON.
# Pass this script to --control-probe so Sagad catches wrong-tenant/wrong-record writes.
# Required env vars: STAGING_PG_DSN, CANARY_ID

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${CANARY_ID:?set CANARY_ID to the untouched canary record ID}"

psql "$STAGING_PG_DSN" -v ON_ERROR_STOP=1 -v canary_id="$CANARY_ID" -Atc \
  "SELECT json_build_object(
     'id', id,
     'balance_cents', balance_cents,
     'plan', plan
   )::text
   FROM customers
   WHERE id = :'canary_id';"

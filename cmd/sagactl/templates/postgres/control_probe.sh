#!/usr/bin/env bash
set -euo pipefail

# Prints an untouched canary row that must never change as JSON. Read-only.
# Required env vars: STAGING_PG_DSN, CANARY_ID
# EDIT: the table and columns to match your schema.

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${CANARY_ID:?set CANARY_ID to a disposable row ID}"

# SQL is read from stdin because psql does not expand :'vars' inside -c.
psql "$STAGING_PG_DSN" -X -q -At -v ON_ERROR_STOP=1 -v id="$CANARY_ID" <<'SQL'
SELECT json_build_object('id', id, 'balance_cents', balance_cents)::text
FROM customers
WHERE id = :'id';
SQL

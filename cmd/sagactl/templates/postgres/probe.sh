#!/usr/bin/env bash
set -euo pipefail

# Prints the row that act.sh changes as JSON. Read-only.
# Required env vars: STAGING_PG_DSN, TARGET_ID
# EDIT: the table and columns to match your schema.

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${TARGET_ID:?set TARGET_ID to a disposable row ID}"

# SQL is read from stdin because psql does not expand :'vars' inside -c.
psql "$STAGING_PG_DSN" -X -q -At -v ON_ERROR_STOP=1 -v id="$TARGET_ID" <<'SQL'
SELECT json_build_object('id', id, 'balance_cents', balance_cents)::text
FROM customers
WHERE id = :'id';
SQL

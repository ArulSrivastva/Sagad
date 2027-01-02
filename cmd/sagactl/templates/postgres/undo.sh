#!/usr/bin/env bash
set -euo pipefail

# Subtracts exactly what SAGAD_CALL_KEY added, at most once. It applies a delta
# instead of restoring a snapshot, so concurrent changes survive.
# Required env vars: STAGING_PG_DSN
# EDIT: the table and columns to match act.sh.

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${SAGAD_CALL_KEY:?SAGAD_CALL_KEY is set by sagactl; export it to run by hand}"

psql "$STAGING_PG_DSN" -X -q -At -v ON_ERROR_STOP=1 \
  -v call_key="$SAGAD_CALL_KEY" <<'SQL'
WITH op AS (
  UPDATE sagad_starter_ops SET undone = true
  WHERE call_key = :'call_key' AND NOT undone
  RETURNING target_id, amount_cents
)
UPDATE customers SET balance_cents = balance_cents - op.amount_cents
FROM op
WHERE customers.id::text = op.target_id;
SQL

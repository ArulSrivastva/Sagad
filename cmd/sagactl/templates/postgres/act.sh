#!/usr/bin/env bash
set -euo pipefail

# Credits the target row once per SAGAD_CALL_KEY and records it in a ledger.
# Required env vars: STAGING_PG_DSN, TARGET_ID
# Optional: AMOUNT_CENTS (default 500)
# Set by sagactl: SAGAD_CALL_KEY, SAGAD_TEST_INT (with --torture)
# EDIT: the table and columns. Use a disposable staging database.

: "${STAGING_PG_DSN:?set STAGING_PG_DSN to your staging Postgres connection string}"
: "${TARGET_ID:?set TARGET_ID to a disposable row ID}"
: "${SAGAD_CALL_KEY:?SAGAD_CALL_KEY is set by sagactl; export it to run by hand}"

amount="${SAGAD_TEST_INT:-${AMOUNT_CENTS:-500}}"

# The ledger insert and the update are one statement, so both happen or neither.
psql "$STAGING_PG_DSN" -X -q -At -v ON_ERROR_STOP=1 \
  -v call_key="$SAGAD_CALL_KEY" -v id="$TARGET_ID" -v amount="$amount" <<'SQL'
SET client_min_messages = warning;
CREATE TABLE IF NOT EXISTS sagad_starter_ops (
  call_key     text PRIMARY KEY,
  target_id    text NOT NULL,
  amount_cents bigint NOT NULL,
  undone       boolean NOT NULL DEFAULT false
);
WITH op AS (
  INSERT INTO sagad_starter_ops (call_key, target_id, amount_cents)
  VALUES (:'call_key', :'id', :'amount'::bigint)
  ON CONFLICT (call_key) DO NOTHING
  RETURNING amount_cents
)
UPDATE customers SET balance_cents = balance_cents + op.amount_cents
FROM op
WHERE customers.id = :'id';
SQL

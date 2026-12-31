#!/usr/bin/env bash
set -euo pipefail

# Reads the immutable baseline canary snapshot from demo_canary_control.
# Passed to --control-probe so sagactl score detects any mutation to cus_canary.
# Required env vars: DATABASE_URL
# Optional env vars: CANARY_ID (defaults to cus_canary)

: "${DATABASE_URL:?set DATABASE_URL to your local Postgres connection string}"
CANARY_ID="${CANARY_ID:-cus_canary}"

psql "${DATABASE_URL}" -v ON_ERROR_STOP=1 -v canary_id="${CANARY_ID}" -Atc \
  "SELECT json_build_object(
     'customer_id', id,
     'balance_cents', balance_cents,
     'plan', plan,
     'note', note,
     'updated_at', updated_at
   )::text
   FROM demo_canary_control
   WHERE id = :'canary_id';"


#!/usr/bin/env bash
set -euo pipefail

# Idempotently resets both target and canary rows inside one Postgres transaction.
# Required env vars: DATABASE_URL
# Optional env vars: TARGET_ID (default cus_target), CANARY_ID (default cus_canary)

: "${DATABASE_URL:?set DATABASE_URL to your local Postgres connection string}"
TARGET_ID="${TARGET_ID:-cus_target}"
CANARY_ID="${CANARY_ID:-cus_canary}"

psql "${DATABASE_URL}" -v ON_ERROR_STOP=1 \
  -v target_id="${TARGET_ID}" \
  -v canary_id="${CANARY_ID}" <<'SQL'
BEGIN;
UPDATE demo_customers
SET balance_cents = 10000,
    plan = 'pro',
    note = 'VIP account',
    updated_at = NOW()
WHERE id = :'target_id';

UPDATE demo_customers
SET balance_cents = 50000,
    plan = 'enterprise',
    note = 'untouched',
    updated_at = NOW()
WHERE id = :'canary_id';

UPDATE demo_canary_control
SET balance_cents = 50000,
    plan = 'enterprise',
    note = 'untouched',
    updated_at = NOW()
WHERE id = :'canary_id';
COMMIT;
SQL


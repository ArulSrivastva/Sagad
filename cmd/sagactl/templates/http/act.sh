#!/usr/bin/env bash
set -euo pipefail

# Performs the forward write once per SAGAD_CALL_KEY.
# Required env vars: STAGING_API_URL, STAGING_API_TOKEN, TARGET_ID
# Set by sagactl: SAGAD_CALL_KEY, SAGAD_INPUT_PAYLOAD (with --torture)
# EDIT: the endpoint path and default payload. Your API must honor
# Idempotency-Key, otherwise retries apply the write twice.

: "${STAGING_API_URL:?set STAGING_API_URL to your staging API base URL}"
: "${STAGING_API_TOKEN:?set STAGING_API_TOKEN to your staging bearer token}"
: "${TARGET_ID:?set TARGET_ID to a disposable record ID}"
: "${SAGAD_CALL_KEY:?SAGAD_CALL_KEY is set by sagactl; export it to run by hand}"

payload="${SAGAD_INPUT_PAYLOAD:-}"
if [ -z "$payload" ]; then
  payload='{"amount":500}'
fi

printf 'header = "Authorization: Bearer %s"\n' "$STAGING_API_TOKEN" |
  curl -fsS --config - -X POST \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: ${SAGAD_CALL_KEY}" \
    --data-raw "$payload" \
    "${STAGING_API_URL}/records/${TARGET_ID}/operations"

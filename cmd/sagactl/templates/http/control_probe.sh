#!/usr/bin/env bash
set -euo pipefail

# Prints an untouched canary record that must never change as JSON. Read-only.
# Required env vars: STAGING_API_URL, STAGING_API_TOKEN, CANARY_ID
# EDIT: the endpoint path below to match your API.

: "${STAGING_API_URL:?set STAGING_API_URL to your staging API base URL}"
: "${STAGING_API_TOKEN:?set STAGING_API_TOKEN to your staging bearer token}"
: "${CANARY_ID:?set CANARY_ID to a disposable record ID}"

# The token goes through stdin so it never appears in the process list.
printf 'header = "Authorization: Bearer %s"\n' "$STAGING_API_TOKEN" |
  curl -fsS --config - -H "Accept: application/json" \
    "${STAGING_API_URL}/records/${CANARY_ID}"

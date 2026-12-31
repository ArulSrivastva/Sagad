#!/usr/bin/env bash
set -euo pipefail

# Queries a REST API endpoint as JSON using an env-supplied auth token.
# Never hardcode credentials in probe scripts.
# Required env vars: STAGING_API_URL, STAGING_API_TOKEN

: "${STAGING_API_URL:?set STAGING_API_URL to the read-only target endpoint URL}"
: "${STAGING_API_TOKEN:?set STAGING_API_TOKEN to your staging bearer token}"

curl -fsSL \
  -H "Accept: application/json" \
  -H "Authorization: Bearer ${STAGING_API_TOKEN}" \
  "$STAGING_API_URL"

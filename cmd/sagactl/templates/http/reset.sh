#!/usr/bin/env bash
set -euo pipefail

# Restores both fixtures between trials (use with --runs and --reset).
# Required env vars: STAGING_API_URL, STAGING_API_TOKEN, TARGET_ID, CANARY_ID
# EDIT: the endpoint path. Point this at disposable staging data only.

: "${STAGING_API_URL:?set STAGING_API_URL to your staging API base URL}"
: "${STAGING_API_TOKEN:?set STAGING_API_TOKEN to your staging bearer token}"
: "${TARGET_ID:?set TARGET_ID to a disposable record ID}"
: "${CANARY_ID:?set CANARY_ID to the canary record ID}"

for id in "$TARGET_ID" "$CANARY_ID"; do
  printf 'header = "Authorization: Bearer %s"\n' "$STAGING_API_TOKEN" |
    curl -fsS --config - -X POST "${STAGING_API_URL}/records/${id}/reset"
done

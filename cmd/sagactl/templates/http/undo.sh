#!/usr/bin/env bash
set -euo pipefail

# Reverses only the operation created under SAGAD_CALL_KEY.
# Required env vars: STAGING_API_URL, STAGING_API_TOKEN
# EDIT: the endpoint path. It must succeed when the operation is already
# reversed or unknown, and must not overwrite later changes by other callers.

: "${STAGING_API_URL:?set STAGING_API_URL to your staging API base URL}"
: "${STAGING_API_TOKEN:?set STAGING_API_TOKEN to your staging bearer token}"
: "${SAGAD_CALL_KEY:?SAGAD_CALL_KEY is set by sagactl; export it to run by hand}"

# -f makes 401/403 exit non-zero, so a revoked token is never swallowed.
printf 'header = "Authorization: Bearer %s"\n' "$STAGING_API_TOKEN" |
  curl -fsS --config - -X DELETE \
    "${STAGING_API_URL}/operations/${SAGAD_CALL_KEY}"

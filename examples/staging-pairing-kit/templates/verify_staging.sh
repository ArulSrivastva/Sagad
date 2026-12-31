#!/usr/bin/env bash
set -euo pipefail

# Wrapper invoking sagactl verify with staging-safe defaults.
# Required env vars: PROBE_CMD, ACT_CMD, UNDO_CMD
# Optional env vars: CONTROL_PROBE_CMD, IGNORE_FIELDS, REPORT_OUT, LEFTOVERS_OUT

: "${PROBE_CMD:?set PROBE_CMD to your read-only probe command}"
: "${ACT_CMD:?set ACT_CMD to your forward action command}"
: "${UNDO_CMD:?set UNDO_CMD to your undo/revert command}"

IGNORE_FIELDS="${IGNORE_FIELDS:-updated_at,etag,request_id}"
REPORT_OUT="${REPORT_OUT:-sagad-verify-report.md}"
LEFTOVERS_OUT="${LEFTOVERS_OUT:-sagad-leftovers.json}"

ARGS=(
  verify
  --probe "$PROBE_CMD"
  --act "$ACT_CMD"
  --undo "$UNDO_CMD"
  --ignore-fields "$IGNORE_FIELDS"
  --report-out "$REPORT_OUT"
  --leftovers-out "$LEFTOVERS_OUT"
)

if [ -n "${CONTROL_PROBE_CMD:-}" ]; then
  ARGS+=(--control-probe "$CONTROL_PROBE_CMD")
fi

sagactl "${ARGS[@]}"

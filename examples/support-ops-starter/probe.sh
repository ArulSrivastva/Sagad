#!/usr/bin/env sh
set -eu
STATE="${SUPPORT_OPS_STATE:-/tmp/sagad_support_ops_state.json}"
if [ ! -f "$STATE" ]; then
  echo '{"balance_cents":0,"updated_at":"init"}'
  exit 0
fi
cat "$STATE"

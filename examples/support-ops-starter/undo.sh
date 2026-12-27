#!/usr/bin/env sh
set -eu
STATE="${SUPPORT_OPS_STATE:-/tmp/sagad_support_ops_state.json}"
UNDO_KEYS="${SUPPORT_OPS_UNDO_KEYS:-/tmp/sagad_support_ops_undo_keys.txt}"
touch "$UNDO_KEYS"
if grep -Fxq "${SAGAD_CALL_KEY:-}" "$UNDO_KEYS" 2>/dev/null; then
  exit 0
fi
BAL=0
if [ -f "$STATE" ]; then
  BAL="$(sed -n 's/.*"balance_cents":\([0-9-]*\).*/\1/p' "$STATE")"
  BAL="${BAL:-0}"
fi
NEW_BAL=$((BAL - 4500))
printf '{"balance_cents":%d,"updated_at":"%s"}\n' "$NEW_BAL" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$STATE"
echo "${SAGAD_CALL_KEY:-}" >> "$UNDO_KEYS"

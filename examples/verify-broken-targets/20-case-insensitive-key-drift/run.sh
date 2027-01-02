#!/usr/bin/env bash
# Usage: run.sh          broken rollback, exits 2
#        run.sh fixed    case-preserving rollback, exits 0
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/../../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT
TARGET_BIN="${TMP_DIR}/verify-target"
SAGACTL_BIN="${TMP_DIR}/sagactl"
STATE_FILE="${TMP_DIR}/state.json"
MODE=20-case-insensitive-key-drift
case "${1:-}" in
  "") ;;
  fixed) MODE="${MODE}-fixed" ;;
  *) echo "usage: $0 [fixed]" >&2; exit 1 ;;
esac
(cd "${ROOT_DIR}" && go build -o "${TARGET_BIN}" ./examples/verify-broken-targets/target && go build -o "${SAGACTL_BIN}" ./cmd/sagactl)
"${SAGACTL_BIN}" verify \
  --probe "${TARGET_BIN} -mode=${MODE} -state=${STATE_FILE} -op=probe" \
  --act   "${TARGET_BIN} -mode=${MODE} -state=${STATE_FILE} -op=act" \
  --undo  "${TARGET_BIN} -mode=${MODE} -state=${STATE_FILE} -op=undo" \
  --ignore-fields updated_at \
  --concurrent-act "${TARGET_BIN} -mode=${MODE} -state=${STATE_FILE} -op=concurrent_act" --torture
